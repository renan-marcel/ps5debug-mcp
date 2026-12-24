//! Pure-Rust DWARF source-level debugging engine for `ps5debug-mcp`.
//!
//! Maps runtime PS5 virtual addresses <-> DWARF `file:line:function` + source snippets,
//! resolves `file:line` and symbol names to live PS5 breakpoint addresses, and symbolizes
//! JSON crash dumps emitted by `ps5debugd.elf` (`ps5_debug_crash_dump`).

use std::fs;
use std::path::{Path, PathBuf};

use addr2line::Context;
use gimli::{EndianSlice, RunTimeEndian};
use object::{Object, ObjectSection, ObjectSymbol};
use serde_json::{json, Value};

pub const DWARF_DEFAULT_PORT: u16 = 8794;

pub const DWARF_MCP_INSTRUCTIONS: &str = "\
Host-side DWARF source-level debugging companion for ps5debug-mcp. \
Load local unstripped ELF files with their PS5 runtime base address (from ps5_debug_proc_maps), \
resolve addresses to function/file:line + source code snippets, find breakpoint addresses from file:line or function names, \
and symbolize crash dumps from ps5_debug_crash_dump.";

pub const DWARF_MCP_TOOLS_JSON: &str = r#"[
  {
    "name": "ps5_dwarf_load_elf",
    "description": "Load a local ELF with DWARF debug info and associate it with its live PS5 runtime load_base (from ps5_debug_proc_maps).",
    "inputSchema": {
      "type": "object",
      "properties": {
        "elf_path": {"type": "string", "description": "Local path to unstripped ELF binary"},
        "load_base": {"type": "string", "description": "PS5 runtime base address in hex (e.g. '0x400000' or '0x0')"},
        "module_name": {"type": "string", "description": "Optional display name (defaults to filename)"}
      },
      "required": ["elf_path"]
    },
    "annotations": {"readOnlyHint": false, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_dwarf_resolve_addr",
    "description": "Resolve a live PS5 runtime address to function name, file:line:column, inline call chain, and surrounding source code lines.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "address": {"type": "string", "description": "Live PS5 hex address (0x...)"},
        "context_lines": {"type": "integer", "minimum": 0, "maximum": 20, "default": 4}
      },
      "required": ["address"]
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_dwarf_resolve_location",
    "description": "Resolve a source file + line number OR a function/symbol name into live PS5 runtime address(es) for setting source-level breakpoints.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "file": {"type": "string", "description": "Source file path or suffix (e.g. 'main.c' or 'src/player.rs')"},
        "line": {"type": "integer", "minimum": 1, "description": "1-based source line number"},
        "symbol": {"type": "string", "description": "Function or symbol name substring/exact match"}
      }
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_dwarf_symbolize_crash_dump",
    "description": "Enrich a JSON crash dump from ps5_debug_crash_dump with DWARF function names, file:line locations, and source snippets for RIP and every backtrace frame.",
    "inputSchema": {
      "type": "object",
      "properties": {
        "dump_json": {"type": "string", "description": "Raw JSON string returned by ps5_debug_crash_dump"},
        "context_lines": {"type": "integer", "minimum": 0, "maximum": 10, "default": 3}
      },
      "required": ["dump_json"]
    },
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  },
  {
    "name": "ps5_dwarf_list_modules",
    "description": "List all loaded local DWARF ELF modules, their runtime load bases, symbol counts, and line-entry counts.",
    "inputSchema": {"type": "object", "properties": {}},
    "annotations": {"readOnlyHint": true, "idempotentHint": true, "destructiveHint": false, "openWorldHint": false}
  }
]"#;

#[derive(Clone, Debug)]
pub struct SymbolEntry {
    pub name: String,
    pub elf_addr: u64,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct LineEntry {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub elf_addr: u64,
}

pub struct LoadedElf {
    pub name: String,
    pub path: PathBuf,
    pub load_base: u64,
    pub elf_min_vaddr: u64,
    pub elf_max_vaddr: u64,
    pub raw_bytes: Vec<u8>,
    pub symbols: Vec<SymbolEntry>,
    pub lines: Vec<LineEntry>,
}

impl LoadedElf {
    pub fn load(path: &Path, load_base: u64, module_name: Option<&str>) -> Result<Self, String> {
        let raw_bytes = fs::read(path).map_err(|e| format!("failed to read ELF: {}", e))?;
        let obj = object::File::parse(&*raw_bytes)
            .map_err(|e| format!("failed to parse ELF object: {}", e))?;

        let mut min_v = u64::MAX;
        let mut max_v = 0u64;
        for sec in obj.sections() {
            let a = sec.address();
            let sz = sec.size();
            if a != 0 && sz != 0 {
                min_v = min_v.min(a);
                max_v = max_v.max(a.saturating_add(sz));
            }
        }
        if min_v == u64::MAX {
            min_v = 0;
        }

        let mut symbols = Vec::new();
        for sym in obj.symbols().chain(obj.dynamic_symbols()) {
            if let Ok(name) = sym.name() {
                if !name.is_empty() && sym.address() != 0 {
                    symbols.push(SymbolEntry {
                        name: name.to_string(),
                        elf_addr: sym.address(),
                        size: sym.size(),
                    });
                }
            }
        }

        // Index DWARF line rows for fast `file:line -> addr` lookup.
        let mut lines = Vec::new();
        let endian = if obj.is_little_endian() {
            RunTimeEndian::Little
        } else {
            RunTimeEndian::Big
        };
        let load_sec = |id: gimli::SectionId| -> Result<EndianSlice<'_, RunTimeEndian>, gimli::Error> {
            let data = obj
                .section_by_name(id.name())
                .and_then(|s| s.data().ok())
                .unwrap_or(&[]);
            Ok(EndianSlice::new(data, endian))
        };
        if let Ok(dwarf) = gimli::Dwarf::load(&load_sec) {
            let mut units = dwarf.units();
            while let Ok(Some(hdr)) = units.next() {
                if let Ok(unit) = dwarf.unit(hdr) {
                    if let Some(prog) = unit.line_program.clone() {
                        let comp_dir = unit
                            .comp_dir
                            .as_ref()
                            .and_then(|d| d.to_string().ok())
                            .map(|s| s.to_string())
                            .unwrap_or_default();
                        let mut rows = prog.rows();
                        while let Ok(Some((header, row))) = rows.next_row() {
                            if row.end_sequence() {
                                continue;
                            }
                            let Some(line_nz) = row.line() else {
                                continue;
                            };
                            let file_path = row
                                .file(header)
                                .map(|f| resolve_dwarf_file(&dwarf, &unit, header, f, &comp_dir))
                                .unwrap_or_default();
                            if file_path.is_empty() {
                                continue;
                            }
                            let col = match row.column() {
                                gimli::ColumnType::LeftEdge => 0,
                                gimli::ColumnType::Column(c) => c.get() as u32,
                            };
                            lines.push(LineEntry {
                                file: file_path,
                                line: line_nz.get() as u32,
                                col,
                                elf_addr: row.address(),
                            });
                        }
                    }
                }
            }
        }

        let name = module_name
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("module.elf")
                    .to_string()
            });

        Ok(Self {
            name,
            path: path.to_path_buf(),
            load_base,
            elf_min_vaddr: min_v,
            elf_max_vaddr: max_v,
            raw_bytes,
            symbols,
            lines,
        })
    }

    pub fn runtime_to_elf(&self, runtime_addr: u64) -> Option<u64> {
        if self.load_base == 0 {
            if runtime_addr >= self.elf_min_vaddr && runtime_addr < self.elf_max_vaddr {
                Some(runtime_addr)
            } else {
                None
            }
        } else {
            let rel = runtime_addr.checked_sub(self.load_base)?;
            // Support PIE (elf_min_vaddr ~ 0) and non-PIE ELFs cleanly.
            let candidate = if rel >= self.elf_min_vaddr && rel < self.elf_max_vaddr {
                rel
            } else {
                rel.checked_add(self.elf_min_vaddr)?
            };
            if candidate >= self.elf_min_vaddr && candidate < self.elf_max_vaddr {
                Some(candidate)
            } else {
                None
            }
        }
    }

    pub fn elf_to_runtime(&self, elf_addr: u64) -> u64 {
        if self.load_base == 0 {
            elf_addr
        } else if elf_addr >= self.elf_min_vaddr && self.elf_min_vaddr >= 0x100000 {
            self.load_base.wrapping_add(elf_addr - self.elf_min_vaddr)
        } else {
            self.load_base.wrapping_add(elf_addr)
        }
    }

    pub fn resolve_elf_addr(&self, elf_addr: u64, context_lines: usize) -> Option<Value> {
        let obj = object::File::parse(&*self.raw_bytes).ok()?;
        let endian = if obj.is_little_endian() {
            RunTimeEndian::Little
        } else {
            RunTimeEndian::Big
        };
        let load_sec = |id: gimli::SectionId| -> Result<EndianSlice<'_, RunTimeEndian>, gimli::Error> {
            let data = obj
                .section_by_name(id.name())
                .and_then(|s| s.data().ok())
                .unwrap_or(&[]);
            Ok(EndianSlice::new(data, endian))
        };
        let mut frames_json = Vec::new();
        if let Ok(dwarf) = gimli::Dwarf::load(&load_sec) {
            if let Ok(ctx) = Context::from_dwarf(dwarf) {
                if let Ok(mut frames) = ctx.find_frames(elf_addr).skip_all_loads() {
                    while let Ok(Some(frame)) = frames.next() {
                        let func = frame
                            .function
                            .as_ref()
                            .and_then(|f| f.demangle().ok())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| "<unknown>".to_string());
                        let file = frame
                            .location
                            .as_ref()
                            .and_then(|l| l.file)
                            .unwrap_or("")
                            .to_string();
                        let line = frame.location.as_ref().and_then(|l| l.line).unwrap_or(0);
                        let col = frame.location.as_ref().and_then(|l| l.column).unwrap_or(0);
                        let snippet = if context_lines > 0 && !file.is_empty() && line > 0 {
                            read_source_snippet(&file, line as usize, context_lines)
                        } else {
                            None
                        };
                        frames_json.push(json!({
                            "function": func,
                            "file": file,
                            "line": line,
                            "column": col,
                            "source_lines": snippet
                        }));
                    }
                }
            }
        }

        // Fallback to ELF symbol table if DWARF frames weren't present.
        if frames_json.is_empty() {
            if let Some(sym) = self.find_nearest_symbol(elf_addr) {
                frames_json.push(json!({
                    "function": sym.name,
                    "file": "",
                    "line": 0,
                    "column": 0,
                    "symbol_offset": format!("0x{:x}", elf_addr.saturating_sub(sym.elf_addr)),
                }));
            }
        }

        if frames_json.is_empty() {
            return None;
        }

        Some(json!({
            "module": self.name,
            "runtime_addr": format!("0x{:016x}", self.elf_to_runtime(elf_addr)),
            "elf_addr": format!("0x{:016x}", elf_addr),
            "frames": frames_json,
        }))
    }

    fn find_nearest_symbol(&self, elf_addr: u64) -> Option<&SymbolEntry> {
        let mut best: Option<&SymbolEntry> = None;
        for sym in &self.symbols {
            if sym.elf_addr <= elf_addr {
                let in_range = sym.size == 0 || elf_addr < sym.elf_addr.saturating_add(sym.size);
                if in_range
                    && best.is_none_or(|b| sym.elf_addr > b.elf_addr)
                {
                    best = Some(sym);
                }
            }
        }
        best
    }
}

fn resolve_dwarf_file(
    dwarf: &gimli::Dwarf<EndianSlice<'_, RunTimeEndian>>,
    unit: &gimli::Unit<EndianSlice<'_, RunTimeEndian>>,
    header: &gimli::LineProgramHeader<EndianSlice<'_, RunTimeEndian>>,
    file: &gimli::FileEntry<EndianSlice<'_, RunTimeEndian>>,
    comp_dir: &str,
) -> String {
    let fname = dwarf
        .attr_string(unit, file.path_name())
        .ok()
        .and_then(|s| s.to_string().ok())
        .map(|s| s.to_string())
        .unwrap_or_default();
    if fname.is_empty() {
        return String::new();
    }
    let dir = file
        .directory(header)
        .and_then(|d| dwarf.attr_string(unit, d).ok())
        .and_then(|s| s.to_string().ok())
        .map(|s| s.to_string())
        .unwrap_or_default();
    if Path::new(&fname).is_absolute() {
        fname
    } else if !dir.is_empty() {
        if Path::new(&dir).is_absolute() || comp_dir.is_empty() {
            format!("{}/{}", dir.trim_end_matches('/'), fname)
        } else {
            format!(
                "{}/{}/{}",
                comp_dir.trim_end_matches('/'),
                dir.trim_end_matches('/'),
                fname
            )
        }
    } else if !comp_dir.is_empty() {
        format!("{}/{}", comp_dir.trim_end_matches('/'), fname)
    } else {
        fname
    }
}

fn read_source_snippet(file: &str, target_line: usize, radius: usize) -> Option<Vec<Value>> {
    let content = fs::read_to_string(file).ok()?;
    let lines: Vec<&str> = content.lines().collect();
    if target_line == 0 || target_line > lines.len() {
        return None;
    }
    let start = target_line.saturating_sub(radius).max(1);
    let end = (target_line + radius).min(lines.len());
    let mut out = Vec::new();
    for ln in start..=end {
        out.push(json!({
            "line": ln,
            "current": ln == target_line,
            "text": lines[ln - 1],
        }));
    }
    Some(out)
}

/// Multi-module DWARF registry for a debugging session.
#[derive(Default)]
pub struct DwarfRegistry {
    pub modules: Vec<LoadedElf>,
}

impl DwarfRegistry {
    pub fn load_elf(
        &mut self,
        elf_path: &str,
        load_base: u64,
        module_name: Option<&str>,
    ) -> Result<Value, String> {
        let elf = LoadedElf::load(Path::new(elf_path), load_base, module_name)?;
        let summary = json!({
            "loaded": true,
            "module": elf.name,
            "elf_path": elf.path.display().to_string(),
            "load_base": format!("0x{:016x}", elf.load_base),
            "elf_range": format!("0x{:016x}..0x{:016x}", elf.elf_min_vaddr, elf.elf_max_vaddr),
            "symbols_count": elf.symbols.len(),
            "line_entries_count": elf.lines.len(),
        });
        if let Some(pos) = self.modules.iter().position(|m| m.name == elf.name) {
            self.modules[pos] = elf;
        } else {
            self.modules.push(elf);
        }
        Ok(summary)
    }

    pub fn resolve_addr(&self, runtime_addr: u64, context_lines: usize) -> Value {
        for m in &self.modules {
            if let Some(elf_addr) = m.runtime_to_elf(runtime_addr) {
                if let Some(resolved) = m.resolve_elf_addr(elf_addr, context_lines) {
                    return resolved;
                }
            }
        }
        json!({
            "resolved": false,
            "runtime_addr": format!("0x{:016x}", runtime_addr),
            "error": "address not found in any loaded DWARF ELF module"
        })
    }

    pub fn resolve_location(&self, file: Option<&str>, line: Option<u32>, symbol: Option<&str>) -> Value {
        let mut matches = Vec::new();
        if let (Some(f), Some(ln)) = (file, line) {
            let needle = f.replace('\\', "/").to_ascii_lowercase();
            for m in &self.modules {
                for le in &m.lines {
                    let norm = le.file.replace('\\', "/").to_ascii_lowercase();
                    if (norm == needle || norm.ends_with(&needle)) && le.line == ln {
                        matches.push(json!({
                            "kind": "line",
                            "module": m.name,
                            "file": le.file,
                            "line": le.line,
                            "column": le.col,
                            "elf_addr": format!("0x{:016x}", le.elf_addr),
                            "runtime_addr": format!("0x{:016x}", m.elf_to_runtime(le.elf_addr)),
                        }));
                        if matches.len() >= 32 {
                            break;
                        }
                    }
                }
            }
        }
        if let Some(sym_q) = symbol {
            let needle = sym_q.to_ascii_lowercase();
            for m in &self.modules {
                for sym in &m.symbols {
                    if sym.name.to_ascii_lowercase().contains(&needle) {
                        matches.push(json!({
                            "kind": "symbol",
                            "module": m.name,
                            "symbol": sym.name,
                            "size": sym.size,
                            "elf_addr": format!("0x{:016x}", sym.elf_addr),
                            "runtime_addr": format!("0x{:016x}", m.elf_to_runtime(sym.elf_addr)),
                        }));
                        if matches.len() >= 32 {
                            break;
                        }
                    }
                }
            }
        }
        json!({
            "count": matches.len(),
            "matches": matches,
        })
    }

    pub fn symbolize_crash_dump(&self, dump_json: &str, context_lines: usize) -> Result<Value, String> {
        let mut val: Value =
            serde_json::from_str(dump_json).map_err(|e| format!("invalid crash dump JSON: {}", e))?;

        if let Some(rip_str) = val
            .get("regs")
            .and_then(|r| r.get("rip"))
            .and_then(|v| v.as_str())
        {
            if let Some(rip) = ps5_debug_core::inspector::parse_addr_u64(rip_str) {
                let sym = self.resolve_addr(rip, context_lines);
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("rip_symbolized".to_string(), sym);
                }
            }
        }

        if let Some(frames) = val.get_mut("backtrace").and_then(|b| b.as_array_mut()) {
            for f in frames.iter_mut() {
                if let Some(rip_str) = f.get("rip").and_then(|v| v.as_str()) {
                    if let Some(rip) = ps5_debug_core::inspector::parse_addr_u64(rip_str) {
                        let sym = self.resolve_addr(rip, context_lines);
                        if let Some(fobj) = f.as_object_mut() {
                            fobj.insert("symbolized".to_string(), sym);
                        }
                    }
                }
            }
        }

        Ok(val)
    }

    pub fn list_modules(&self) -> Value {
        let mods: Vec<Value> = self
            .modules
            .iter()
            .map(|m| {
                json!({
                    "module": m.name,
                    "elf_path": m.path.display().to_string(),
                    "load_base": format!("0x{:016x}", m.load_base),
                    "elf_range": format!("0x{:016x}..0x{:016x}", m.elf_min_vaddr, m.elf_max_vaddr),
                    "symbols_count": m.symbols.len(),
                    "line_entries_count": m.lines.len(),
                })
            })
            .collect();
        json!({ "modules": mods })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ps5_debug_core::crash_dump::CrashDump;
    use ps5_mcp_core::buf::StackBuf;

    #[test]
    fn symbolize_crash_dump_accepts_core_schema() {
        let mut dump = CrashDump::empty();
        dump.valid = true;
        dump.pid = 99;
        dump.tid = 10099;
        dump.signal = 11;
        dump.regs.rip = 0x401000;
        dump.frames[0] = ps5_debug_core::crash_dump::StackFrame {
            rip: 0x401000,
            rbp: 0x7fff_0000,
            rsp: 0x7ffe_ff00,
        };
        dump.frame_count = 1;
        let mut s = StackBuf::<4096>::new();
        dump.write_json(&mut s);

        let reg = DwarfRegistry::default();
        let out = reg.symbolize_crash_dump(s.as_str(), 2).unwrap();
        assert_eq!(out["signal_name"], "SIGSEGV");
        assert!(out["rip_symbolized"].is_object());
        assert!(out["backtrace"][0]["symbolized"].is_object());
    }
}
