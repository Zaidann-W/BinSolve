"""Static mitigation checks derived from ELF metadata and dynamic symbols."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from binsolve import __version__
from binsolve.analyzers.elf.parser import (
    format_segment_flags,
    get_dynamic_symbol_names,
    get_dynamic_tags,
    open_elf,
)
from binsolve.core.models import (
    AnalyzerMetadata,
    AnalyzerResult,
    ProtectionResult,
    ProtectionStatus,
)

_PF_X = 0x1
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_DF_1_PIE = 0x08000000

_CANARY_SYMBOLS = ("__stack_chk_fail", "__stack_chk_fail_local", "__stack_chk_guard")

_NX_LIMITATION = (
    "PT_GNU_STACK describes stack permissions only; it does not prevent code-reuse "
    "attacks using existing executable mappings."
)
_PIE_LIMITATION = (
    "PIE depends on address-space layout randomization configured by the operating "
    "system; static analysis cannot confirm that ASLR is active at runtime."
)
_CANARY_ENABLED_LIMITATION = (
    "An imported stack-check symbol confirms runtime support, but it does not prove "
    "that every function is instrumented."
)
_CANARY_UNKNOWN_LIMITATION = (
    "Stack checks can be inlined, linked statically, or provided by another runtime; "
    "absence of imported stack-check symbols is not proof that the canary is disabled."
)
_RELRO_FULL_LIMITATION = (
    "Full RELRO protects only regions placed inside PT_GNU_RELRO; other writable data "
    "remains writable."
)
_RELRO_PARTIAL_LIMITATION = (
    "Lazy-binding entries such as .got.plt can remain writable, so Partial RELRO is "
    "weaker than Full RELRO."
)


def detect_nx(elf: Any) -> ProtectionResult:
    """Classify NX from PT_GNU_STACK permissions."""
    stack_segments = [
        segment for segment in elf.iter_segments() if segment["p_type"] == "PT_GNU_STACK"
    ]
    if not stack_segments:
        return ProtectionResult(
            name="NX",
            status=ProtectionStatus.UNKNOWN,
            evidence=["No PT_GNU_STACK program header was found."],
            explanation=(
                "NX could not be confirmed from ELF metadata. Without GNU_STACK metadata, "
                "stack executability may depend on kernel or architecture defaults."
            ),
            limitations=[
                "Static analysis cannot observe the final memory permissions applied by "
                "the kernel when the binary is loaded."
            ],
        )

    flags = int(stack_segments[0]["p_flags"])
    flags_text = format_segment_flags(flags)
    if flags & _PF_X:
        return ProtectionResult(
            name="NX",
            status=ProtectionStatus.DISABLED,
            evidence=[f"PT_GNU_STACK has the execute flag set (flags: {flags_text})."],
            explanation=(
                "The stack is explicitly marked executable, so injected code on the stack "
                "is not blocked by NX."
            ),
            limitations=[_NX_LIMITATION],
        )

    return ProtectionResult(
        name="NX",
        status=ProtectionStatus.ENABLED,
        evidence=[f"PT_GNU_STACK is present without the execute flag (flags: {flags_text})."],
        explanation=(
            "The stack is marked non-executable, so code injected onto the stack should be "
            "blocked by NX."
        ),
        limitations=[_NX_LIMITATION],
    )


def _dynamic_flag_values(tags: list[Any], tag_name: str) -> int:
    combined = 0
    for tag in tags:
        if tag.entry.d_tag == tag_name:
            combined |= int(tag.entry.d_val)
    return combined


def detect_pie(elf: Any) -> ProtectionResult:
    """Classify PIE from ELF type, DF_1_PIE, and PT_INTERP metadata."""
    elf_type = str(elf.header["e_type"])
    if elf_type == "ET_EXEC":
        return ProtectionResult(
            name="PIE",
            status=ProtectionStatus.DISABLED,
            evidence=["ELF type is ET_EXEC, which uses a fixed load address."],
            explanation=(
                "The executable is not position-independent, so its load addresses are "
                "fixed unless a non-standard loader relocates it."
            ),
            limitations=[_PIE_LIMITATION],
        )

    if elf_type != "ET_DYN":
        return ProtectionResult(
            name="PIE",
            status=ProtectionStatus.UNKNOWN,
            evidence=[f"ELF type is {elf_type}, which is not a loadable executable image."],
            explanation=(
                "PIE is not meaningful for this ELF type. Only linked executables and shared "
                "objects can be evaluated."
            ),
            limitations=[
                "Relocatable objects and core files must be linked or loaded before PIE applies."
            ],
        )

    flags_1 = _dynamic_flag_values(get_dynamic_tags(elf), "DT_FLAGS_1")
    has_pie_flag = bool(flags_1 & _DF_1_PIE)
    has_interpreter = any(segment["p_type"] == "PT_INTERP" for segment in elf.iter_segments())

    evidence: list[str] = []
    if has_pie_flag:
        evidence.append("Dynamic tag DF_1_PIE is set in DT_FLAGS_1.")
    if has_interpreter:
        evidence.append("ELF type is ET_DYN and a PT_INTERP dynamic loader is present.")

    if has_pie_flag or has_interpreter:
        return ProtectionResult(
            name="PIE",
            status=ProtectionStatus.ENABLED,
            evidence=evidence,
            explanation=(
                "The executable uses a position-independent layout and can be loaded at a "
                "randomized base address when ASLR is active."
            ),
            limitations=[_PIE_LIMITATION],
        )

    return ProtectionResult(
        name="PIE",
        status=ProtectionStatus.UNKNOWN,
        evidence=["ELF type is ET_DYN without DF_1_PIE and without a PT_INTERP segment."],
        explanation=(
            "The file is position-independent in form, but its metadata does not identify "
            "it as a PIE executable. It may be a shared object or an unmarked static PIE."
        ),
        limitations=[
            "Shared objects and unusual static PIE binaries require manual review before "
            "classifying PIE."
        ],
    )


def detect_canary(elf: Any) -> ProtectionResult:
    """Classify stack canary support using imported stack-check symbols."""
    symbols = set(get_dynamic_symbol_names(elf))
    found = [name for name in _CANARY_SYMBOLS if name in symbols]
    if found:
        return ProtectionResult(
            name="Canary",
            status=ProtectionStatus.ENABLED,
            evidence=[f"Dynamic symbol {name} is present." for name in found],
            explanation=(
                "The binary references stack-check runtime symbols, which is strong evidence "
                "that stack protector instrumentation is present."
            ),
            limitations=[_CANARY_ENABLED_LIMITATION],
        )

    return ProtectionResult(
        name="Canary",
        status=ProtectionStatus.UNKNOWN,
        evidence=[
            "No imported __stack_chk_fail, __stack_chk_fail_local, or __stack_chk_guard "
            "symbol was found in the dynamic symbol table."
        ],
        explanation=(
            "Stack canary usage could not be confirmed from dynamic symbols. The absence of "
            "imported stack-check symbols alone does not prove that the binary lacks a canary."
        ),
        limitations=[_CANARY_UNKNOWN_LIMITATION],
    )


def detect_relro(elf: Any) -> ProtectionResult:
    """Classify RELRO as Full, Partial, Disabled, or Unknown from GNU_RELRO and BIND_NOW tags."""
    elf_type = str(elf.header["e_type"])
    if elf_type in {"ET_REL", "ET_CORE"}:
        return ProtectionResult(
            name="RELRO",
            status=ProtectionStatus.UNKNOWN,
            evidence=[f"ELF type is {elf_type}; RELRO applies only to loaded images."],
            explanation=(
                "RELRO is a loader mitigation for executables and shared objects, so it "
                "cannot be evaluated on this file type."
            ),
            limitations=[
                "The object must be linked or loaded before loader-applied RELRO can be checked."
            ],
        )

    has_relro_segment = any(segment["p_type"] == "PT_GNU_RELRO" for segment in elf.iter_segments())
    if not has_relro_segment:
        return ProtectionResult(
            name="RELRO",
            status=ProtectionStatus.DISABLED,
            evidence=["No PT_GNU_RELRO program header was found."],
            explanation=(
                "The ELF file requests no RELRO region, so the dynamic loader has no "
                "relocation tables to remap as read-only after startup."
            ),
            limitations=[
                "This check follows the GNU_RELRO program header; linkers or loaders with "
                "non-standard layouts are not considered."
            ],
        )

    tags = get_dynamic_tags(elf)
    eager_evidence: list[str] = []
    if any(tag.entry.d_tag == "DT_BIND_NOW" for tag in tags):
        eager_evidence.append("Dynamic tag DT_BIND_NOW is present.")
    if _dynamic_flag_values(tags, "DT_FLAGS") & _DF_BIND_NOW:
        eager_evidence.append("DF_BIND_NOW is set in DT_FLAGS.")
    if _dynamic_flag_values(tags, "DT_FLAGS_1") & _DF_1_NOW:
        eager_evidence.append("DF_1_NOW is set in DT_FLAGS_1.")

    if eager_evidence:
        return ProtectionResult(
            name="RELRO",
            status=ProtectionStatus.ENABLED,
            detail="full",
            evidence=["PT_GNU_RELRO segment is present.", *eager_evidence],
            explanation=(
                "The GNU_RELRO region is present and relocations are bound eagerly, so the "
                "loader makes the protected region read-only after relocation (Full RELRO)."
            ),
            limitations=[_RELRO_FULL_LIMITATION],
        )

    return ProtectionResult(
        name="RELRO",
        status=ProtectionStatus.ENABLED,
        detail="partial",
        evidence=[
            "PT_GNU_RELRO segment is present.",
            "No eager-binding flag (DT_BIND_NOW, DF_BIND_NOW, or DF_1_NOW) was found.",
        ],
        explanation=(
            "The RELRO region is protected, but lazy binding is still allowed. This is "
            "Partial RELRO, which typically leaves .got.plt writable."
        ),
        limitations=[_RELRO_PARTIAL_LIMITATION],
    )


class ProtectionAnalyzer:
    """Analyzer that reports NX, PIE, Canary, and RELRO with evidence."""

    def __init__(self) -> None:
        self.metadata = AnalyzerMetadata(
            id="elf.protections",
            name="ELF Protection Analyzer",
            version=__version__,
            description="Detects NX, PIE, stack canary, and RELRO from ELF metadata.",
        )

    def analyze(self, path: Path) -> AnalyzerResult:
        """Analyze protection metadata and return one result per mitigation."""
        with open_elf(path) as elf:
            protections = [
                detect_nx(elf),
                detect_pie(elf),
                detect_canary(elf),
                detect_relro(elf),
            ]
        return AnalyzerResult(analyzer=self.metadata, protections=protections)
