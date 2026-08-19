"""Purpose-built harmless binaries, generated rather than committed.

Every parser phase of v7 needs files to parse. There are three ways to get
them, and only one of them is acceptable here:

* real malware - obviously not, and not needed to test a parser
* committed binaries of unknown provenance - a repository nobody can audit
* files built by code - what this module does

Built files can be varied per test ("two sections, no imports, an overlay"),
regenerated at will, and deliberately corrupted in one named way at a time,
which is what the adversarial phase needs. They are also the one part of a
malware analysis platform that can honestly claim to have no capability: the
code sections here contain a return instruction and padding.

The builders are validated against pefile in ``tests/unit/test_corpus.py``, so a
failure in an analyzer means the analyzer is wrong rather than the fixture.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

# -- PE constants ------------------------------------------------------------

DOS_HEADER_SIZE = 0x40
PE_SIGNATURE = b"PE\x00\x00"
COFF_HEADER_SIZE = 20
OPTIONAL_HEADER_SIZE = 0xF0  # PE32+, with all sixteen data directories
SECTION_HEADER_SIZE = 40

MACHINE_AMD64 = 0x8664
MAGIC_PE32_PLUS = 0x20B
SUBSYSTEM_CONSOLE = 3

CHARACTERISTICS_EXECUTABLE = 0x0022  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

SECTION_CODE = 0x60000020  # CODE | EXECUTE | READ
SECTION_DATA = 0xC0000040  # INITIALIZED_DATA | READ | WRITE
SECTION_RDATA = 0x40000040  # INITIALIZED_DATA | READ

FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000

EXPORT_DIRECTORY_INDEX = 0
IMPORT_DIRECTORY_INDEX = 1
DATA_DIRECTORY_COUNT = 16

#: A fixed date so two builds of one description are byte-identical. 2020-09-13.
DEFAULT_TIMESTAMP = 1_600_000_000

#: ``ret``, repeated. The most inert thing that is still plausibly code.
RETURN_INSTRUCTION = b"\xc3"


def _align(value: int, alignment: int) -> int:
    return ((value + alignment - 1) // alignment) * alignment


@dataclass
class _Section:
    name: str
    data: bytes
    characteristics: int


@dataclass
class PeBuilder:
    """Builds a small, valid, harmless PE32+ image.

    Every deliberate defect is a named argument to :meth:`build` rather than a
    separate builder, so a test says which single thing is wrong with the file
    it is using.
    """

    timestamp: int = DEFAULT_TIMESTAMP
    _sections: list[_Section] = field(default_factory=list)
    _imports: dict[str, list[str]] = field(default_factory=dict)
    _exports: tuple[str, list[str]] | None = None
    _overlay: bytes = b""

    def with_section(
        self, name: str, data: bytes, *, characteristics: int | None = None
    ) -> PeBuilder:
        """Add one section. Adding any section replaces the defaults."""
        if characteristics is None:
            characteristics = SECTION_CODE if name == ".text" else SECTION_DATA
        self._sections.append(_Section(name=name, data=data, characteristics=characteristics))
        return self

    def with_imports(self, imports: dict[str, list[str]]) -> PeBuilder:
        """Import the named functions from the named libraries.

        The import table is built properly - descriptors, lookup table, address
        table, hint/name entries - because imphash is computed from it and a
        fake would make every import-based test meaningless.
        """
        self._imports = {library: list(names) for library, names in imports.items()}
        return self

    def with_exports(self, library_name: str, functions: list[str]) -> PeBuilder:
        """Export the named functions under the given library name.

        The library name lives in the export directory rather than in the
        filename, which is exactly why it is worth reporting: it is what the
        file calls itself, and it need not match what it was saved as.
        """
        self._exports = (library_name, list(functions))
        return self

    def with_overlay(self, data: bytes) -> PeBuilder:
        """Append bytes past the end of the last section."""
        self._overlay = data
        return self

    def build(
        self,
        *,
        truncate_to: int | None = None,
        lie_about_section_size: int | None = None,
        lie_about_section_count: int | None = None,
        lie_about_import_directory: int | None = None,
        lie_about_entry_point: int | None = None,
        lie_about_section_offset: int | None = None,
    ) -> bytes:
        """Assemble the file.

        ``lie_about_*`` produce headers that contradict the file they describe,
        which is what AC-33 is about: a parser reports what a header claims, and
        the claim is not always true.
        """
        sections = list(self._sections) or [
            _Section(".text", RETURN_INSTRUCTION * 64, SECTION_CODE),
            _Section(".data", b"harmless bytes\x00", SECTION_DATA),
        ]

        generated = (1 if self._imports else 0) + (1 if self._exports else 0)
        headers_size = _align(
            DOS_HEADER_SIZE
            + len(PE_SIGNATURE)
            + COFF_HEADER_SIZE
            + OPTIONAL_HEADER_SIZE
            + SECTION_HEADER_SIZE * (len(sections) + generated),
            FILE_ALIGNMENT,
        )

        laid_out, import_directory, export_directory = self._lay_out(sections, headers_size)
        if lie_about_import_directory is not None:
            import_directory = (lie_about_import_directory, import_directory[1] or 20)

        image_size = _align(
            laid_out[-1].virtual_address + max(laid_out[-1].virtual_size, 1), SECTION_ALIGNMENT
        )
        code = next((entry for entry in laid_out if entry.characteristics & 0x20), laid_out[0])

        header = bytearray()
        header += _dos_header()
        header += PE_SIGNATURE
        header += _coff_header(
            section_count=lie_about_section_count
            if lie_about_section_count is not None
            else len(laid_out),
            timestamp=self.timestamp,
        )
        header += _optional_header(
            entry_point=(
                lie_about_entry_point
                if lie_about_entry_point is not None
                else code.virtual_address
            ),
            code_base=code.virtual_address,
            image_size=image_size,
            headers_size=headers_size,
            code_size=sum(entry.size for entry in laid_out if entry.characteristics & 0x20),
            data_size=sum(entry.size for entry in laid_out if not entry.characteristics & 0x20),
            import_directory=import_directory,
            export_directory=export_directory,
        )
        for index, entry in enumerate(laid_out):
            declared = entry.size
            if index == 0 and lie_about_section_size is not None:
                declared = lie_about_section_size
            offset_claim = entry.offset
            if index == 0 and lie_about_section_offset is not None:
                offset_claim = lie_about_section_offset
            header += _section_header(
                entry, declared_size=declared, declared_offset=offset_claim
            )

        image = bytearray(header)
        image += b"\x00" * (headers_size - len(image))
        for entry in laid_out:
            image += b"\x00" * (entry.offset - len(image))
            image += entry.data
        image += b"\x00" * (_align(len(image), FILE_ALIGNMENT) - len(image))
        image += self._overlay

        if truncate_to is not None:
            return bytes(image[:truncate_to])
        return bytes(image)

    def _lay_out(
        self, sections: list[_Section], headers_size: int
    ) -> tuple[list[_PlacedSection], tuple[int, int], tuple[int, int]]:
        """Assign file offsets and RVAs, and build the import section if asked."""
        placed: list[_PlacedSection] = []
        offset = headers_size
        rva = SECTION_ALIGNMENT

        for section in sections:
            padded = section.data + b"\x00" * (
                _align(max(len(section.data), 1), FILE_ALIGNMENT) - len(section.data)
            )
            placed.append(
                _PlacedSection(
                    name=section.name,
                    data=padded,
                    virtual_size=len(section.data),
                    virtual_address=rva,
                    offset=offset,
                    characteristics=section.characteristics,
                )
            )
            offset += len(padded)
            rva += _align(max(len(section.data), 1), SECTION_ALIGNMENT)

        import_directory = (0, 0)
        export_directory = (0, 0)

        if self._imports:
            blob, import_directory = _import_blob(self._imports, rva)
            placed.append(_placed(".rdata", blob, rva, offset))
            offset += placed[-1].size
            rva += _align(max(len(blob), 1), SECTION_ALIGNMENT)

        if self._exports:
            library, functions = self._exports
            blob, export_directory = _export_blob(library, functions, rva)
            placed.append(_placed(".edata", blob, rva, offset))

        return placed, import_directory, export_directory


@dataclass
class _PlacedSection:
    name: str
    data: bytes
    virtual_size: int
    virtual_address: int
    offset: int
    characteristics: int

    @property
    def size(self) -> int:
        return len(self.data)


def _dos_header() -> bytes:
    """A DOS header with no stub. ``e_lfanew`` points straight at the PE header."""
    header = bytearray(b"\x00" * DOS_HEADER_SIZE)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = struct.pack("<I", DOS_HEADER_SIZE)
    return bytes(header)


def _coff_header(*, section_count: int, timestamp: int) -> bytes:
    return struct.pack(
        "<HHIIIHH",
        MACHINE_AMD64,
        section_count,
        timestamp,
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        OPTIONAL_HEADER_SIZE,
        CHARACTERISTICS_EXECUTABLE,
    )


def _placed(name: str, blob: bytes, rva: int, offset: int) -> _PlacedSection:
    """Pad a generated blob to the file alignment and place it."""
    padded = blob + b"\x00" * (_align(max(len(blob), 1), FILE_ALIGNMENT) - len(blob))
    return _PlacedSection(
        name=name,
        data=padded,
        virtual_size=len(blob),
        virtual_address=rva,
        offset=offset,
        characteristics=SECTION_RDATA,
    )


def _optional_header(
    *,
    entry_point: int,
    code_base: int,
    image_size: int,
    headers_size: int,
    code_size: int,
    data_size: int,
    import_directory: tuple[int, int],
    export_directory: tuple[int, int] = (0, 0),
) -> bytes:
    header = struct.pack(
        "<HBBIIIII",
        MAGIC_PE32_PLUS,
        14,  # MajorLinkerVersion
        0,  # MinorLinkerVersion
        code_size,
        data_size,
        0,  # SizeOfUninitializedData
        entry_point,
        code_base,
    )
    header += struct.pack(
        "<QIIHHHHHHIIIIHH",
        0x140000000,  # ImageBase
        SECTION_ALIGNMENT,
        FILE_ALIGNMENT,
        6,  # MajorOperatingSystemVersion
        0,
        0,  # MajorImageVersion
        0,
        6,  # MajorSubsystemVersion
        0,
        0,  # Win32VersionValue
        image_size,
        headers_size,
        0,  # CheckSum
        SUBSYSTEM_CONSOLE,
        0x8160,  # DllCharacteristics: ASLR, DEP, high entropy VA
    )
    header += struct.pack(
        "<QQQQII",
        0x100000,  # SizeOfStackReserve
        0x1000,  # SizeOfStackCommit
        0x100000,  # SizeOfHeapReserve
        0x1000,  # SizeOfHeapCommit
        0,  # LoaderFlags
        DATA_DIRECTORY_COUNT,
    )

    directories = [(0, 0)] * DATA_DIRECTORY_COUNT
    directories[IMPORT_DIRECTORY_INDEX] = import_directory
    directories[EXPORT_DIRECTORY_INDEX] = export_directory
    for address, size in directories:
        header += struct.pack("<II", address, size)

    assert len(header) == OPTIONAL_HEADER_SIZE, len(header)
    return header


def _section_header(
    section: _PlacedSection, *, declared_size: int, declared_offset: int | None = None
) -> bytes:
    name = section.name.encode()[:8].ljust(8, b"\x00")
    return name + struct.pack(
        "<IIIIIIHHI",
        max(section.virtual_size, 1),
        section.virtual_address,
        declared_size,
        section.offset if declared_offset is None else declared_offset,
        0,  # PointerToRelocations
        0,  # PointerToLinenumbers
        0,  # NumberOfRelocations
        0,  # NumberOfLinenumbers
        section.characteristics,
    )


def _import_blob(
    imports: dict[str, list[str]], base_rva: int
) -> tuple[bytes, tuple[int, int]]:
    """Build a real import table: descriptors, lookup table, address table, names.

    Laid out in one blob so every internal pointer is a simple offset from the
    section's RVA. PE32+ thunks are eight bytes wide.
    """
    descriptor_size = 20
    descriptors_size = descriptor_size * (len(imports) + 1)

    thunks: dict[str, int] = {}
    names_blob = bytearray()
    name_rvas: dict[tuple[str, str], int] = {}
    library_rvas: dict[str, int] = {}

    # Thunk arrays come first so their addresses are known before the
    # descriptors that point at them are written.
    cursor = descriptors_size
    for library, functions in imports.items():
        thunks[library] = cursor
        # Lookup table and address table, both null-terminated, then a copy.
        cursor += 8 * (len(functions) + 1) * 2

    names_start = cursor
    for library, functions in imports.items():
        for function in functions:
            name_rvas[(library, function)] = names_start + len(names_blob)
            names_blob += struct.pack("<H", 0) + function.encode() + b"\x00"
            if len(names_blob) % 2:
                names_blob += b"\x00"
        library_rvas[library] = names_start + len(names_blob)
        names_blob += library.encode() + b"\x00"
        if len(names_blob) % 2:
            names_blob += b"\x00"

    blob = bytearray(names_start + len(names_blob))
    blob[names_start:] = names_blob

    for index, (library, functions) in enumerate(imports.items()):
        lookup_rva = thunks[library]
        address_rva = lookup_rva + 8 * (len(functions) + 1)

        for table_rva in (lookup_rva, address_rva):
            for position, function in enumerate(functions):
                struct.pack_into(
                    "<Q",
                    blob,
                    table_rva + 8 * position,
                    base_rva + name_rvas[(library, function)],
                )
            struct.pack_into("<Q", blob, table_rva + 8 * len(functions), 0)

        struct.pack_into(
            "<IIIII",
            blob,
            descriptor_size * index,
            base_rva + lookup_rva,  # OriginalFirstThunk
            0,  # TimeDateStamp
            0,  # ForwarderChain
            base_rva + library_rvas[library],  # Name
            base_rva + address_rva,  # FirstThunk
        )

    return bytes(blob), (base_rva, descriptors_size)


def _export_blob(
    library: str, functions: list[str], base_rva: int
) -> tuple[bytes, tuple[int, int]]:
    """Build an export directory: the function table, the name pointers, the ordinals.

    Ordinals are written relative to a base of one, as a real image does, so an
    analyzer reporting them is reporting something checkable.
    """
    directory_size = 40
    count = len(functions)

    functions_rva = directory_size
    names_rva = functions_rva + 4 * count
    ordinals_rva = names_rva + 4 * count
    strings_rva = ordinals_rva + 2 * count

    strings = bytearray()
    library_offset = strings_rva
    strings += library.encode() + b"\x00"

    name_offsets: list[int] = []
    for function in functions:
        name_offsets.append(strings_rva + len(strings))
        strings += function.encode() + b"\x00"

    blob = bytearray(strings_rva + len(strings))
    blob[strings_rva:] = strings

    struct.pack_into(
        "<IIHHIIIIIII",
        blob,
        0,
        0,  # Characteristics
        DEFAULT_TIMESTAMP,
        0,  # MajorVersion
        0,  # MinorVersion
        base_rva + library_offset,  # Name
        1,  # Base ordinal
        count,  # NumberOfFunctions
        count,  # NumberOfNames
        base_rva + functions_rva,
        base_rva + names_rva,
        base_rva + ordinals_rva,
    )

    for index, name_offset in enumerate(name_offsets):
        # Every export points at the entry point. What is exported is the
        # subject here; what it would do is not.
        struct.pack_into("<I", blob, functions_rva + 4 * index, SECTION_ALIGNMENT)
        struct.pack_into("<I", blob, names_rva + 4 * index, base_rva + name_offset)
        struct.pack_into("<H", blob, ordinals_rva + 2 * index, index)

    return bytes(blob), (base_rva, directory_size)


def minimal_pe() -> bytes:
    """The smallest file this module considers a well-formed PE.

    Two sections, no imports, no overlay. Used wherever a test needs "a PE" and
    does not care what is in it.
    """
    return PeBuilder().build()


# -- ELF constants -----------------------------------------------------------

ELF_MAGIC = b"\x7fELF"
ELF_HEADER_SIZE = 64
PROGRAM_HEADER_SIZE = 56
SECTION_HEADER_SIZE = 64

ELF_CLASS_64 = 2
ELF_DATA_LSB = 1
ELF_TYPE_EXEC = 2
ELF_MACHINE_X86_64 = 0x3E

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3

SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOBITS = 8

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

DT_NEEDED = 1
DT_STRTAB = 5
DT_NULL = 0

SECTION_FLAG_BITS = {"write": SHF_WRITE, "alloc": SHF_ALLOC, "execute": SHF_EXECINSTR}

#: Where the image is loaded, and therefore where .text ends up.
ELF_IMAGE_BASE = 0x400000
ELF_TEXT_ADDRESS = 0x401000

SYMBOL_ENTRY_SIZE = 24


@dataclass
class _ElfSection:
    name: str
    data: bytes
    kind: int
    flags: int
    address: int = 0
    link: int = 0
    entry_size: int = 0
    info: int = 0


@dataclass
class ElfBuilder:
    """Builds a small, valid, harmless ELF64 image.

    Deliberately not a runnable program: the code section is a return
    instruction repeated. What makes it useful is that everything a static
    analyzer reads - the header, the section table, the program headers, the
    dynamic section - is really there and really consistent, so an analyzer that
    reports something wrong about it is wrong.
    """

    machine: int = ELF_MACHINE_X86_64
    entry_point: int = ELF_TEXT_ADDRESS
    _sections: list[_ElfSection] = field(default_factory=list)
    _needed: list[str] = field(default_factory=list)
    _interpreter: str | None = None
    _symbols: list[str] = field(default_factory=list)

    def with_section(
        self, name: str, data: bytes, *, flags: tuple[str, ...] = ("alloc",)
    ) -> ElfBuilder:
        """Add one section. Adding any section replaces the default .text."""
        self._sections.append(
            _ElfSection(
                name=name,
                data=data,
                kind=SHT_PROGBITS,
                flags=sum(SECTION_FLAG_BITS[flag] for flag in flags),
                address=ELF_TEXT_ADDRESS,
            )
        )
        return self

    def with_needed(self, libraries: list[str]) -> ElfBuilder:
        """Record DT_NEEDED entries - the libraries the loader is asked for."""
        self._needed = list(libraries)
        return self

    def with_interpreter(self, interpreter: str) -> ElfBuilder:
        """Add a PT_INTERP segment naming the dynamic loader."""
        self._interpreter = interpreter
        return self

    def with_symbols(self, names: list[str]) -> ElfBuilder:
        """Add a symbol table, which is what makes a binary "not stripped"."""
        self._symbols = list(names)
        return self

    def build(
        self,
        *,
        truncate_to: int | None = None,
        lie_about_section_size: int | None = None,
    ) -> bytes:
        """Assemble the file, optionally with one named defect."""
        sections = list(self._sections) or [
            _ElfSection(
                name=".text",
                data=RETURN_INSTRUCTION * 64,
                kind=SHT_PROGBITS,
                flags=SHF_ALLOC | SHF_EXECINSTR,
                address=ELF_TEXT_ADDRESS,
            )
        ]

        interpreter_bytes = (
            self._interpreter.encode() + b"\x00" if self._interpreter is not None else b""
        )

        dynamic_strings = bytearray(b"\x00")
        needed_offsets: list[int] = []
        for library in self._needed:
            needed_offsets.append(len(dynamic_strings))
            dynamic_strings += library.encode() + b"\x00"

        symbol_strings = bytearray(b"\x00")
        symbol_offsets: list[int] = []
        for symbol in self._symbols:
            symbol_offsets.append(len(symbol_strings))
            symbol_strings += symbol.encode() + b"\x00"

        # Section indices are assigned before the bodies are built, because the
        # dynamic and symbol sections have to point at their string tables.
        table: list[_ElfSection] = [
            _ElfSection(name="", data=b"", kind=0, flags=0),
            *sections,
        ]

        dynstr_index = 0
        if self._needed:
            dynstr_index = len(table) + 1  # .dynamic is added first, then .dynstr
            table.append(
                _ElfSection(
                    name=".dynamic",
                    data=_dynamic_entries(needed_offsets),
                    kind=SHT_DYNAMIC,
                    flags=SHF_ALLOC | SHF_WRITE,
                    address=ELF_TEXT_ADDRESS + 0x2000,
                    link=dynstr_index,
                    entry_size=16,
                )
            )
            table.append(
                _ElfSection(
                    name=".dynstr",
                    data=bytes(dynamic_strings),
                    kind=SHT_STRTAB,
                    flags=SHF_ALLOC,
                    address=ELF_TEXT_ADDRESS + 0x3000,
                )
            )

        if self._symbols:
            strtab_index = len(table) + 1
            table.append(
                _ElfSection(
                    name=".symtab",
                    data=_symbol_entries(symbol_offsets),
                    kind=SHT_SYMTAB,
                    flags=0,
                    link=strtab_index,
                    entry_size=SYMBOL_ENTRY_SIZE,
                    info=1,
                )
            )
            table.append(
                _ElfSection(
                    name=".strtab",
                    data=bytes(symbol_strings),
                    kind=SHT_STRTAB,
                    flags=0,
                )
            )

        if interpreter_bytes:
            table.append(
                _ElfSection(
                    name=".interp",
                    data=interpreter_bytes,
                    kind=SHT_PROGBITS,
                    flags=SHF_ALLOC,
                    address=ELF_IMAGE_BASE + 0x200,
                )
            )

        names_blob = bytearray(b"\x00")
        name_offsets: dict[str, int] = {"": 0}
        for section in table:
            if section.name and section.name not in name_offsets:
                name_offsets[section.name] = len(names_blob)
                names_blob += section.name.encode() + b"\x00"
        shstrtab_index = len(table)
        name_offsets[".shstrtab"] = len(names_blob)
        names_blob += b".shstrtab\x00"
        table.append(
            _ElfSection(name=".shstrtab", data=bytes(names_blob), kind=SHT_STRTAB, flags=0)
        )

        segments = _segments(interpreter_bytes)
        body_start = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE * len(segments)

        offsets: list[int] = []
        body = bytearray()
        for section in table:
            if not section.data:
                offsets.append(0)
                continue
            offsets.append(body_start + len(body))
            body += section.data

        section_table_offset = body_start + len(body)

        image = bytearray()
        image += _elf_header(
            machine=self.machine,
            entry_point=self.entry_point,
            program_header_count=len(segments),
            section_header_offset=section_table_offset,
            section_header_count=len(table),
            shstrtab_index=shstrtab_index,
        )
        for segment in segments:
            image += segment(body_start)
        image += body

        for index, section in enumerate(table):
            declared = len(section.data)
            if index == 1 and lie_about_section_size is not None:
                declared = lie_about_section_size
            image += _elf_section_header(
                name_offset=name_offsets.get(section.name, 0),
                section=section,
                offset=offsets[index],
                declared_size=declared,
            )

        if truncate_to is not None:
            return bytes(image[:truncate_to])
        return bytes(image)


def _elf_header(
    *,
    machine: int,
    entry_point: int,
    program_header_count: int,
    section_header_offset: int,
    section_header_count: int,
    shstrtab_index: int,
) -> bytes:
    identity = (
        ELF_MAGIC
        + bytes([ELF_CLASS_64, ELF_DATA_LSB, 1, 0, 0])
        + b"\x00" * 7
    )
    return identity + struct.pack(
        "<HHIQQQIHHHHHH",
        ELF_TYPE_EXEC,
        machine,
        1,  # e_version
        entry_point,
        ELF_HEADER_SIZE,  # e_phoff
        section_header_offset,
        0,  # e_flags
        ELF_HEADER_SIZE,
        PROGRAM_HEADER_SIZE,
        program_header_count,
        SECTION_HEADER_SIZE,
        section_header_count,
        shstrtab_index,
    )


def _elf_section_header(
    *, name_offset: int, section: _ElfSection, offset: int, declared_size: int
) -> bytes:
    return struct.pack(
        "<IIQQQQIIQQ",
        name_offset,
        section.kind,
        section.flags,
        section.address,
        offset,
        declared_size,
        section.link,
        section.info,
        1,  # sh_addralign
        section.entry_size,
    )


def _segments(interpreter: bytes) -> list:
    """Program headers, as callables that need the body offset to be placed."""

    def loadable(body_start: int) -> bytes:
        return struct.pack(
            "<IIQQQQQQ",
            PT_LOAD,
            0x5,  # read + execute
            0,
            ELF_IMAGE_BASE,
            ELF_IMAGE_BASE,
            body_start,
            body_start,
            0x1000,
        )

    segments = [loadable]

    if interpreter:

        def interp(body_start: int) -> bytes:
            return struct.pack(
                "<IIQQQQQQ",
                PT_INTERP,
                0x4,  # read
                body_start,
                ELF_IMAGE_BASE + 0x200,
                ELF_IMAGE_BASE + 0x200,
                len(interpreter),
                len(interpreter),
                1,
            )

        segments.append(interp)

    return segments


def _dynamic_entries(needed_offsets: list[int]) -> bytes:
    """A .dynamic section: one DT_NEEDED per library, then DT_NULL."""
    blob = bytearray()
    for offset in needed_offsets:
        blob += struct.pack("<QQ", DT_NEEDED, offset)
    blob += struct.pack("<QQ", DT_STRTAB, ELF_TEXT_ADDRESS + 0x3000)
    blob += struct.pack("<QQ", DT_NULL, 0)
    return bytes(blob)


def _symbol_entries(name_offsets: list[int]) -> bytes:
    """A symbol table whose presence is what "not stripped" means.

    The first entry is the reserved null symbol, as in a real object.
    """
    blob = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for offset in name_offsets:
        blob += struct.pack(
            "<IBBHQQ",
            offset,
            0x12,  # GLOBAL FUNC
            0,
            1,  # section index
            ELF_TEXT_ADDRESS,
            1,
        )
    return bytes(blob)


def minimal_elf() -> bytes:
    """A statically linked, stripped, harmless ELF64 executable."""
    return ElfBuilder().build()


# -- Mach-O constants --------------------------------------------------------

MACHO_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE

CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C

MH_EXECUTE = 2

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_UUID = 0x1B
LC_MAIN = 0x80000028

MACHO_HEADER_SIZE = 32
SEGMENT_COMMAND_SIZE = 72
SECTION_SIZE = 80

MACHO_TEXT_ADDRESS = 0x100000000


@dataclass
class MachOBuilder:
    """Builds a small, harmless 64-bit Mach-O image.

    Load commands are written in the order they are added, because the order is
    part of what a reader has to cope with: a file may put its dylibs before its
    segments, and a walker that assumes otherwise is wrong on real files.
    """

    cpu_type: int = CPU_TYPE_X86_64
    entry_offset: int | None = 0x1000
    _segments: list[tuple[str, dict[str, bytes]]] = field(default_factory=list)
    _libraries: list[str] = field(default_factory=list)
    _unknown_commands: list[int] = field(default_factory=list)

    def with_segment(self, name: str, sections: dict[str, bytes]) -> MachOBuilder:
        """Add a segment holding the named sections."""
        self._segments.append((name, dict(sections)))
        return self

    def with_libraries(self, libraries: list[str]) -> MachOBuilder:
        """Add one LC_LOAD_DYLIB per library."""
        self._libraries = list(libraries)
        return self

    def with_unknown_command(self, command: int) -> MachOBuilder:
        """Add a load command this project does not recognise.

        Real files are full of them, and a reader that treats an unknown command
        as an error would fail on almost everything.
        """
        self._unknown_commands.append(command)
        return self

    def build(
        self,
        *,
        truncate_to: int | None = None,
        lie_about_section_size: int | None = None,
        lie_about_command_count: int | None = None,
        lie_about_command_size: int | None = None,
    ) -> bytes:
        """Assemble the file, optionally with one named defect."""
        segments = self._segments or [("__TEXT", {"__text": RETURN_INSTRUCTION * 256})]

        commands: list[bytes] = []
        payloads: list[bytes] = []

        # Bodies follow every command, so their offsets depend on the total
        # command size - which is why the layout is computed in two passes.
        command_size = 0
        for _, sections in segments:
            command_size += SEGMENT_COMMAND_SIZE + SECTION_SIZE * len(sections)
        for library in self._libraries:
            command_size += _dylib_command_size(library)
        command_size += 24 * len(self._unknown_commands)
        if self.entry_offset is not None:
            command_size += 24

        body_start = MACHO_HEADER_SIZE + command_size
        cursor = body_start

        for index, (name, sections) in enumerate(segments):
            placed: list[tuple[str, bytes, int]] = []
            for section_name, data in sections.items():
                placed.append((section_name, data, cursor))
                cursor += len(data)
                payloads.append(data)

            declared = lie_about_section_size if index == 0 and lie_about_section_size else None
            commands.append(_segment_command(name, placed, declared_size=declared))

        for library in self._libraries:
            commands.append(_dylib_command(library))

        for command in self._unknown_commands:
            commands.append(struct.pack("<II", command, 24) + b"\x00" * 16)

        if self.entry_offset is not None:
            commands.append(struct.pack("<IIQQ", LC_MAIN, 24, self.entry_offset, 0))

        if lie_about_command_size is not None and commands:
            first = bytearray(commands[0])
            struct.pack_into("<I", first, 4, lie_about_command_size)
            commands[0] = bytes(first)

        header = struct.pack(
            "<IIIIIIII",
            MACHO_MAGIC_64,
            self.cpu_type,
            3,  # cpu_subtype
            MH_EXECUTE,
            lie_about_command_count if lie_about_command_count is not None else len(commands),
            sum(len(command) for command in commands),
            0x00200085,  # flags: NOUNDEFS | DYLDLINK | TWOLEVEL | PIE
            0,  # reserved
        )

        image = bytearray(header)
        for command in commands:
            image += command
        for payload in payloads:
            image += payload

        if truncate_to is not None:
            return bytes(image[:truncate_to])
        return bytes(image)


def _segment_command(
    name: str, sections: list[tuple[str, bytes, int]], *, declared_size: int | None
) -> bytes:
    """One LC_SEGMENT_64 and the section headers that follow it."""
    size = SEGMENT_COMMAND_SIZE + SECTION_SIZE * len(sections)
    file_size = sum(len(data) for _, data, _ in sections)
    first_offset = sections[0][2] if sections else 0

    command = struct.pack(
        "<II16sQQQQIIII",
        LC_SEGMENT_64,
        size,
        name.encode()[:16].ljust(16, b"\x00"),
        MACHO_TEXT_ADDRESS,
        max(file_size, 1),
        first_offset,
        file_size,
        7,  # maxprot: read | write | execute
        5,  # initprot: read | execute
        len(sections),
        0,
    )

    for index, (section_name, data, offset) in enumerate(sections):
        section_size = len(data)
        if index == 0 and declared_size is not None:
            section_size = declared_size
        command += struct.pack(
            "<16s16sQQIIIIIIII",
            section_name.encode()[:16].ljust(16, b"\x00"),
            name.encode()[:16].ljust(16, b"\x00"),
            MACHO_TEXT_ADDRESS + offset,
            section_size,
            offset,
            0,  # align
            0,  # reloff
            0,  # nreloc
            0x80000400,  # flags: pure instructions
            0,
            0,
            0,
        )

    return command


def _dylib_command_size(library: str) -> int:
    return _align(24 + len(library.encode()) + 1, 8)


def _dylib_command(library: str) -> bytes:
    """One LC_LOAD_DYLIB, with the path stored after the fixed fields."""
    encoded = library.encode() + b"\x00"
    size = _align(24 + len(encoded), 8)
    command = struct.pack(
        "<IIIIII",
        LC_LOAD_DYLIB,
        size,
        24,  # name offset, from the start of the command
        0,  # timestamp
        0,  # current version
        0,  # compatibility version
    )
    return command + encoded.ljust(size - 24, b"\x00")


def minimal_macho() -> bytes:
    """A thin, harmless 64-bit Mach-O executable."""
    return MachOBuilder().build()


def fat_macho() -> bytes:
    """A universal binary holding an x86-64 image and an arm64 image.

    Fat headers are big-endian, unlike everything inside them, which is one of
    the details a hand-written reader has to get right.
    """
    first = MachOBuilder(cpu_type=CPU_TYPE_X86_64).build()
    second = MachOBuilder(cpu_type=CPU_TYPE_ARM64).build()

    header_size = 8 + 20 * 2
    first_offset = _align(header_size, 0x1000)
    second_offset = _align(first_offset + len(first), 0x1000)

    header = struct.pack(">II", FAT_MAGIC, 2)
    header += struct.pack(">IIIII", CPU_TYPE_X86_64, 3, first_offset, len(first), 12)
    header += struct.pack(">IIIII", CPU_TYPE_ARM64, 0, second_offset, len(second), 12)

    image = bytearray(header)
    image += b"\x00" * (first_offset - len(image))
    image += first
    image += b"\x00" * (second_offset - len(image))
    image += second
    return bytes(image)
