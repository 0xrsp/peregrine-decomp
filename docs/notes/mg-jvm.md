# mg-jvm: Java class files, jars and JVM bytecode

Agent notes (2026-12-01) for docs/MANAGED.md §3.4 and the JVM half of M16. Built on the M13 foundations
(docs/notes/mg-found.md); the integrator folds this into MANAGED.md / DESIGN.md.

## What was built

- **Class-file reader** (JVMS ch. 4): constant pool with every tag incl. `Dynamic` / `InvokeDynamic` / `Module` /
  `Package`, two-slot `long` / `double`, modified UTF-8 (through `fmt/vm/reader.h`), fields, methods, and every
  attribute flattened into one table (class, field, method, Code-nested, record-component owners). Known by name:
  Code, ConstantValue, StackMapTable, Exceptions, InnerClasses, EnclosingMethod, Synthetic, Signature, SourceFile,
  SourceDebugExtension, LineNumberTable, LocalVariable(Type)Table, Deprecated, the six annotation attributes,
  AnnotationDefault, BootstrapMethods, MethodParameters, Module / ModulePackages / ModuleMainClass, NestHost /
  NestMembers, Record, PermittedSubclasses. Parsed in place (offsets, no copies).
- **"Java class" VM format row**: flat `.class` files and every `*.class` member of a jar / war / ear / Spring Boot
  jar as one bundle image (all classes in one program). One `VmType` per class, fields, methods (code = Code bytes),
  exception tables → `VmEh`, `CONSTANT_String` literals (MUTF-8). After the last member, every class's constant pool
  is resolved against the whole module: classes / methods / fields defined in the bundle resolve to them (walking
  in-module superclasses and direct interfaces), everything else to one deduplicated `VmRef` (import; scope = the
  package). Entry: `Start-Class` then `Main-Class` from `META-INF/MANIFEST.MF` (first with a `main`), else the only
  `static void main(String[])`. Data symbols for every class (its first byte) and field (its `field_info` record), so
  field xrefs are named (`getstatic` / `putfield` → read / write xrefs to the field).
- **ISA_JVM row**: every opcode (0x00–0xC9, `breakpoint`, `impdep1/2`), `wide` (op id `0x100 | opcode`, javap names
  `iload_w`, `iinc_w`), `tableswitch` / `lookupswitch` with padding relative to the method's code start (zero padding
  enforced), `jsr` / `ret`. Formatter: javap-like with resolved operands — methods / fields / classes of the bundle by
  address (clickable, symbolized), imports by their slot, strings quoted (`ldc "red"`), numbers in shortest
  round-trip form (`1.5f`, `0.1d`, `NaNf`), local variable names from LocalVariableTable as comments
  (`iload 4  // count`, `aload_0 // this`). `invokedynamic` decoded by bootstrap method:
  `lambda java.util.function.Function.apply -> <impl method>` (LambdaMetafactory; the impl method also gets an
  offset xref), `concat "green " + (java.lang.String)` (StringConcatFactory recipe with `\1` / `\2`),
  `typeSwitch { Integer, String, ... }` (SwitchBootstraps), `record toString (left, right)` (ObjectMethods), generic
  otherwise (name, call-site type, bootstrap, static arguments). Condy (`ldc` of a `Dynamic`) uses the same code.
- **Manifest providers**: "Java classes" (class versions, counts of interfaces / enums / records / Kotlin classes,
  manifest main class; for a single class the full class section: version + release, flags, extends / implements,
  source file, generic signature, nest host / members, permitted subclasses, record components, enclosing method,
  inner classes, annotations rendered `@pkg.Ann(a=1, b="x")`, Kotlin `@Metadata` kind / metadata version / `d2`
  names; module-info: name, version, open, requires (transitive / static / mandated + version), exports / opens (with
  targets), uses, provides, packages, main class). "Jar": kind, member counts, MANIFEST.MF main attributes (+ count
  of per-entry sections), signature files, `META-INF/services` providers, multi-release versions with class counts,
  nested archives, Spring Boot section; for exe wrappers the wrapper name and jar offset.
- **Metadata tables** ("Java class"): `classes`, `constant_pool`, `fields`, `methods`, `attributes`,
  `bootstrap_methods`, `inner_classes`, `exception_handlers`, `line_numbers`, `local_variables` (every table spans all
  classes of a bundle with a `class` column).
- **Resources** ("Jar resources"): non-class members of the jar (metadata / resource / nested archive).
- **CT_JAR_EXE** container row: a jar in a PE overlay, offsets relative to the overlay start (appended unchanged,
  Launch4j / exe4j / JSmooth style) or absolute (`zip -A` style, rebased into a copy), or in a resource (type 688 /
  RCDATA / "JAR", WinRun4J); lists one member `app.jar` (CE_CONTAINER) so `--member app.jar` opens the bundle and
  `app.jar!pkg/Main.class` a class. Only jars are claimed (MANIFEST.MF or `.class` entries); other appended zips stay
  with the generic zip-overlay row, which loses against this row on the same span. Wrapper name from stub strings.
- **CAFEBABE split**: the class row's `detect` requires major 45–90, minor 0 / 0xFFFF from major 56 on, and valid
  constant-pool tags across the available prefix (fat Mach-O CPU types put zero bytes there). `fat_container_detect`
  now also requires `image_detect == FMT_MACHO`, so a class file is never listed as a fat Mach-O container (before,
  any class with major ≤ 64 and plausible bytes could produce bogus fat slices as payloads).

## File map

| File | What |
|---|---|
| `src/fmt/java/jvm_class.h/.cpp` | Class-file parser (`JvmClassFile`), detection, constant-pool accessors / text, attribute lookup, bootstrap methods, flags text, annotation renderer, release names, float / double text |
| `src/fmt/java/jvm_module.h` | `JvmModState` (VmModule.user): parsed classes, constant-pool resolution (`JvmRes`), lookups `jvm_state`, `jvm_class_of_type / _method / _at`, `jvm_params_text` |
| `src/fmt/java/jvm_load.cpp` | `VM_FORMAT_REGISTER` row "Java class": load per class, resolution after the last member, entry, data symbols, display override (methods with parameter lists, overlays `Type[17]`) |
| `src/fmt/java/jvm_isa.cpp` | `ISA_REGISTER` row JVM: opcode table, decoder, switch targets, formatter |
| `src/fmt/java/jvm_jar.h/.cpp` | MANIFEST.MF parser, zip member lookup / read, multi-release overlay of a path |
| `src/fmt/java/jvm_meta.cpp` | Manifest / metadata / resources providers |
| `src/fmt/java/jvm_exe.cpp` | `CT_REGISTER` row CT_JAR_EXE |
| `src/fmt/ar_container.cpp` | (shared, one line) fat container detection defers to `image_detect` |
| `tests/test_jvm.cpp` | javap comparison of every committed class, jars, exe wrappers, detection / manifest units, synthetic switch / wide / truncation, Kotlin metadata, 4 fuzz targets |

## How to use / extend

- CLI: `info`, `funcs`, `disasm --func`, `xrefs <name>`, `strings`, `imports`, `classes`, `manifest`,
  `metadata --table constant_pool|methods|...`, `resources`, `members` / `--member app.jar[!pkg/C.class]` (exe
  wrappers, Spring Boot `BOOT-INF/lib/x.jar`).
- Names: method display = `pkg.Class.name(paramtypes)` (overloads stay distinct, return type omitted); raw symbol
  name = `pkg/Class.name(desc)` (vm_method_raw). Fields: `pkg.Class.field`. Multi-release overlay classes: `pkg.C[17]`.
- Decoder `VmInsn.ops`: [0] main operand (cp index, local slot, branch target **pc**, immediate, atype), [1] second
  (iinc constant, invokeinterface count, multianewarray dims), switches [0] default pc [1] low / npairs [2] high [3] pad.
- T4 (lifting) can use `JvmModState`: `classes[i].res[cp]` gives the resolved target of every member reference, the
  StackMapTable / LocalVariableTable are in the attribute table (`jvm_attr_find(..., JATTR_STACK_MAP_TABLE)`).
- dex shares only `fmt/vm/java_desc.*` (unchanged here); `jvm_params_text` (descriptor → parameter list) could move
  there if mg-dalvik wants the same method display.

## Decisions (with reasons)

1. **Resolution after the last member** (`member_index + 1 == member_count`): `VmFormatDesc` has no "all loaded"
   hook and refs must not be created for classes that a later member defines. The loader keeps every parsed class in
   `VmModule.user` and resolves once; the decoder then never allocates or searches (O(1) per operand).
2. **In-module members resolve through superclasses + direct interfaces** (32 steps cap), JVMS §5.4.3.3-like; a
   member inherited from outside the module becomes a ref with the owner as written in the reference.
3. **Refs are deduplicated per (kind, owner, name, descriptor)** across the bundle; `scope` = dotted package (the
   Imports list groups by it). Array classes of module types resolve to the element type; other array classes become
   type refs (`int[]`).
4. **Fields get an address**: `VmField.data` = their `field_info` record, plus a data symbol, so field accesses are
   ordinary read / write xrefs with names. Classes get a data symbol at their first byte (`ldc` class / `new` /
   `checkcast` / `instanceof` → offset xrefs to it).
5. **Method display includes the parameter list** (not the return type): `funcs` and symbol lookups need unique,
   readable names for overloads; `--at "pkg.C.m(int)"` works.
6. **javap-style but resolved**: operands print the resolved target instead of `#idx // comment`; cp indices remain in
   `VmInsn.ops` and in `metadata --table constant_pool`. `ldc` strings print inline (the listing's string comment
   repeats them: cosmetic).
7. **`jsr` = FLOW_JCC** (target + fall-through approximates the subroutine), **`ret` = FLOW_JMP_IND**.
8. **Entry**: `Start-Class` before `Main-Class` (Spring Boot: the app, not the launcher) when it has a `main`;
   `main()` without parameters accepted for manifest classes (Java 25 instance main). `JvmModState.main_class` keeps
   the manifest class (shown in the manifest) even when the entry falls back.
9. **module-info** is loaded (segment, manifest) but defines no `VmType`; multi-release overlays are separate types,
   name lookups prefer the base version.
10. **CT_JAR_EXE lists the jar as one member** instead of the jar's entries: the jar then opens as a bundle image like
    any jar file, and nested paths go through the generic `!` machinery. Absolute-offset jars are rebased into an arena
    copy (non-zip64 only; zip64 jars stay with the generic zip row). The member name is fixed (`app.jar`).
11. **WinRun4J resource type 688** is from memory of WinRun4J's `RT_JAR_FILE`, not verified (no WinRun4J binary or
    source here); RCDATA and a type named "JAR" are tried too, with up to 16 bytes of magic before `PK\3\4`.
12. **detect accepts majors 45–90** (MANAGED.md says 45–70): future JDKs keep opening; the tag walk keeps fat Mach-O
    out.
13. **Kotlin**: only `@Metadata` k / mv / d2 (names) in the manifest; d1 (protobuf) is not decoded and names are not
    applied to symbols (Kotlin names are already the JVM names in practice).

## Measured (2026-12-01, release, shared machine)

- javap comparison: 137 classes (jdk8 / 17 / 17-g-none / 21 / 25 sets + module-info + MR overlay), 536 methods,
  6690 instructions, 10342 constant-pool entries: all offsets, mnemonics and operands match; every class analyses to
  one function per method with code and no undecodable byte.
- JDK 8 `rt.jar` (63 MB, 19 511 classes): bundle load + resolution 1.5 s, total open + analysis 2.2 s; 172 500 methods,
  154 793 functions, 4.44 M instructions, 1112 external refs.
- `peregrine-tests --fuzz 1000 4242`: 0 crashes, 65 s (all targets incl. Java class ×2, jar, Java exe wrapper).
- Full `peregrine-tests` (PEREGRINE_CORPUS set): 418 168 checks, 0 failed, 33 s.

## Known gaps / left

- No real Launch4j / exe4j / JSmooth / WinRun4J binaries (fixtures are synthetic): wrapper names from stub strings and
  the WinRun4J resource path are untested; exe4j's encrypted / XOR'd jars are not handled.
- Spring Boot nested jars are not merged into the outer bundle (open them with `boot.jar!BOOT-INF/lib/x.jar`); war
  `WEB-INF/lib` likewise.
- Signature files are listed, not verified (no certificate parsing).
- StackMapTable frames are not decoded (only located); MethodParameters / parameter annotations are only in the
  attribute table.
- Kotlin `d1` protobuf, Scala / Groovy metadata: not decoded.
- Bundle layout migration (mg-found gap) applies to jars too.
