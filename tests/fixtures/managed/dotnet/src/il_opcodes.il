// CIL opcode coverage fixture, assembled by the build with the in-box ilasm.exe (tests/fixtures/dotnet.cmake).
// Every ECMA-335 Partition III opcode appears at least once (one-byte and 0xFE-prefixed, short and long branch forms,
// switch, all prefixes), plus tiny / fat method headers, small / fat EH clauses (catch, filter, finally, fault),
// vararg calls, calli, typed references, RVA data, P/Invoke, generics (TypeSpec / MethodSpec / constrained.).
// The code is not meant to run or verify; it only has to assemble. ilasm is run without /OPTIMIZE, so short and long
// forms stay as written.
.assembly extern mscorlib { .publickeytoken = (B7 7A 5C 56 19 34 E0 89) .ver 4:0:0:0 }
.assembly il_opcodes { .ver 0:1:2:3 }
.module il_opcodes.dll

.class public sequential ansi sealed beforefieldinit Pt extends [mscorlib]System.ValueType
{
    .field public int32 X
    .field public int32 Y
}

.class public auto ansi beforefieldinit Gen`1<T> extends [mscorlib]System.Object
{
    .field public !T Value
    .method public hidebysig specialname rtspecialname instance void .ctor() cil managed
    {
        ldarg.0
        call instance void [mscorlib]System.Object::.ctor()
        ret
    }
    .method public hidebysig static !!M Ident<M>(!!M x) cil managed
    {
        ldarg.0
        ret
    }
}

.class private explicit ansi sealed '$Blob16' extends [mscorlib]System.ValueType
{
    .pack 1
    .size 16
}

.class public auto ansi abstract sealed beforefieldinit Ops extends [mscorlib]System.Object
{
    .field public static int32 s_field
    .field public int32 i_field
    .field public static valuetype '$Blob16' s_blob at D_0001

    .method public hidebysig static pinvokeimpl("kernel32.dll" winapi) uint32 GetTickCount() cil managed preservesig {}
    .method public hidebysig static pinvokeimpl("msvcrt.dll" as "strlen" cdecl) native int StrLen(string s) cil managed preservesig {}

    // Tiny header: no locals, < 64 bytes of code, max stack <= 8.
    .method public hidebysig static int32 Tiny(int32 a) cil managed
    {
        .maxstack 2
        ldarg.0
        ldc.i4.1
        add
        ret
    }

    .method public hidebysig static vararg void VarArgs(int32 fixedArg) cil managed
    {
        .maxstack 2
        .locals init (valuetype [mscorlib]System.ArgIterator it)
        ldloca.s it
        arglist
        call instance void [mscorlib]System.ArgIterator::.ctor(valuetype [mscorlib]System.RuntimeArgumentHandle)
        ret
    }

    .method public hidebysig static int32 Loads(int32 a, int64 b, float32 c, float64 d, object o, int32 e, int32 f, int32 g) cil managed
    {
        .maxstack 16
        .locals init (int32 l0, int64 l1, float32 l2, float64 l3, object l4)
        nop
        break
        ldarg.0
        ldarg.1
        ldarg.2
        ldarg.3
        ldarg.s o
        ldarga.s e
        starg.s f
        ldarg g
        ldarga g
        starg g
        ldloc.0
        ldloc.1
        ldloc.2
        ldloc.3
        ldloc.s l4
        ldloca.s l4
        stloc.s l4
        ldloc l4
        ldloca l4
        stloc l4
        stloc.0
        stloc.1
        stloc.2
        stloc.3
        ldnull
        ldc.i4.m1
        ldc.i4.0
        ldc.i4.1
        ldc.i4.2
        ldc.i4.3
        ldc.i4.4
        ldc.i4.5
        ldc.i4.6
        ldc.i4.7
        ldc.i4.8
        ldc.i4.s -100
        ldc.i4 0x12345678
        ldc.i8 0x123456789ABCDEF0
        ldc.r4 1.5
        ldc.r8 -2.25
        ldc.r8 float64(0x7FF8000000000000)
        dup
        pop
        ldstr "plain string"
        ldstr "unicode ü€"
        ldstr bytearray (3D D8 00 DE 00 00 41 00)
        pop
        ret
    }

    .method public hidebysig static void Branches(int32 a, int32 b) cil managed
    {
        .maxstack 4
    L0: ldarg.0
        brfalse.s L0
        ldarg.0
        brtrue.s L0
        ldarg.0 ldarg.1 beq.s L0
        ldarg.0 ldarg.1 bge.s L0
        ldarg.0 ldarg.1 bgt.s L0
        ldarg.0 ldarg.1 ble.s L0
        ldarg.0 ldarg.1 blt.s L0
        ldarg.0 ldarg.1 bne.un.s L0
        ldarg.0 ldarg.1 bge.un.s L0
        ldarg.0 ldarg.1 bgt.un.s L0
        ldarg.0 ldarg.1 ble.un.s L0
        ldarg.0 ldarg.1 blt.un.s L0
        br.s L1
    L1: ldarg.0
        brfalse L2
        ldarg.0
        brtrue L2
        ldarg.0 ldarg.1 beq L2
        ldarg.0 ldarg.1 bge L2
        ldarg.0 ldarg.1 bgt L2
        ldarg.0 ldarg.1 ble L2
        ldarg.0 ldarg.1 blt L2
        ldarg.0 ldarg.1 bne.un L2
        ldarg.0 ldarg.1 bge.un L2
        ldarg.0 ldarg.1 bgt.un L2
        ldarg.0 ldarg.1 ble.un L2
        ldarg.0 ldarg.1 blt.un L2
        br L2
    L2: ldarg.0
        switch (C0, C1, C2, L2, C0)
        br L3
    C0: nop
    C1: nop
    C2: nop
        ldarg.0
        switch ()
    L3: ret
    }

    .method public hidebysig static void Indirect(native int p, object o) cil managed
    {
        .maxstack 4
        ldarg.0 ldind.i1 pop
        ldarg.0 ldind.u1 pop
        ldarg.0 ldind.i2 pop
        ldarg.0 ldind.u2 pop
        ldarg.0 ldind.i4 pop
        ldarg.0 ldind.u4 pop
        ldarg.0 ldind.i8 pop
        ldarg.0 ldind.i pop
        ldarg.0 ldind.r4 pop
        ldarg.0 ldind.r8 pop
        ldarg.0 ldind.ref pop
        ldarg.0 ldarg.1 stind.ref
        ldarg.0 ldc.i4.1 stind.i1
        ldarg.0 ldc.i4.1 stind.i2
        ldarg.0 ldc.i4.1 stind.i4
        ldarg.0 ldc.i8 1 stind.i8
        ldarg.0 ldc.r4 1 stind.r4
        ldarg.0 ldc.r8 1 stind.r8
        ldarg.0 ldarg.0 stind.i
        ret
    }

    .method public hidebysig static int64 Arith(int32 a, int32 b) cil managed
    {
        .maxstack 4
        ldarg.0 ldarg.1 add pop
        ldarg.0 ldarg.1 sub pop
        ldarg.0 ldarg.1 mul pop
        ldarg.0 ldarg.1 div pop
        ldarg.0 ldarg.1 div.un pop
        ldarg.0 ldarg.1 rem pop
        ldarg.0 ldarg.1 rem.un pop
        ldarg.0 ldarg.1 and pop
        ldarg.0 ldarg.1 or pop
        ldarg.0 ldarg.1 xor pop
        ldarg.0 ldarg.1 shl pop
        ldarg.0 ldarg.1 shr pop
        ldarg.0 ldarg.1 shr.un pop
        ldarg.0 neg pop
        ldarg.0 not pop
        ldarg.0 ldarg.1 add.ovf pop
        ldarg.0 ldarg.1 add.ovf.un pop
        ldarg.0 ldarg.1 mul.ovf pop
        ldarg.0 ldarg.1 mul.ovf.un pop
        ldarg.0 ldarg.1 sub.ovf pop
        ldarg.0 ldarg.1 sub.ovf.un pop
        ldarg.0 ldarg.1 ceq pop
        ldarg.0 ldarg.1 cgt pop
        ldarg.0 ldarg.1 cgt.un pop
        ldarg.0 ldarg.1 clt pop
        ldarg.0 ldarg.1 clt.un pop
        ldarg.0 conv.r8 ckfinite pop
        ldarg.0 conv.i8
        ret
    }

    .method public hidebysig static void Conversions(int32 a) cil managed
    {
        .maxstack 2
        ldarg.0 conv.i1 pop
        ldarg.0 conv.i2 pop
        ldarg.0 conv.i4 pop
        ldarg.0 conv.i8 pop
        ldarg.0 conv.r4 pop
        ldarg.0 conv.r8 pop
        ldarg.0 conv.u4 pop
        ldarg.0 conv.u8 pop
        ldarg.0 conv.r.un pop
        ldarg.0 conv.ovf.i1.un pop
        ldarg.0 conv.ovf.i2.un pop
        ldarg.0 conv.ovf.i4.un pop
        ldarg.0 conv.ovf.i8.un pop
        ldarg.0 conv.ovf.u1.un pop
        ldarg.0 conv.ovf.u2.un pop
        ldarg.0 conv.ovf.u4.un pop
        ldarg.0 conv.ovf.u8.un pop
        ldarg.0 conv.ovf.i.un pop
        ldarg.0 conv.ovf.u.un pop
        ldarg.0 conv.ovf.i1 pop
        ldarg.0 conv.ovf.u1 pop
        ldarg.0 conv.ovf.i2 pop
        ldarg.0 conv.ovf.u2 pop
        ldarg.0 conv.ovf.i4 pop
        ldarg.0 conv.ovf.u4 pop
        ldarg.0 conv.ovf.i8 pop
        ldarg.0 conv.ovf.u8 pop
        ldarg.0 conv.u2 pop
        ldarg.0 conv.u1 pop
        ldarg.0 conv.i pop
        ldarg.0 conv.ovf.i pop
        ldarg.0 conv.ovf.u pop
        ldarg.0 conv.u pop
        ret
    }

    .method public hidebysig static object Objects(object o, valuetype Pt* pp, valuetype Pt& rp) cil managed
    {
        .maxstack 6
        .locals init (valuetype Pt v, int32[] arr, typedref tr, class Gen`1<string> g)
        ldarg.1 ldarg.1 cpobj Pt
        ldarg.1 ldobj Pt pop
        ldarg.1 ldloc.0 stobj Pt
        newobj instance void class Gen`1<string>::.ctor() stloc.3
        ldarg.0 castclass [mscorlib]System.String pop
        ldarg.0 isinst [mscorlib]System.String pop
        ldarg.0 unbox Pt pop
        ldarg.0 unbox.any Pt pop
        ldloc.0 box Pt pop
        ldloc.3 ldfld !0 class Gen`1<string>::Value pop
        ldloc.3 ldflda !0 class Gen`1<string>::Value pop
        ldloc.3 ldnull stfld !0 class Gen`1<string>::Value
        ldsfld int32 Ops::s_field pop
        ldsflda int32 Ops::s_field pop
        ldc.i4.0 stsfld int32 Ops::s_field
        ldc.i4.8 newarr [mscorlib]System.Int32 stloc.1
        ldloc.1 ldlen pop
        ldloc.1 ldc.i4.0 ldelema [mscorlib]System.Int32 pop
        ldloc.1 ldc.i4.0 ldelem.i1 pop
        ldloc.1 ldc.i4.0 ldelem.u1 pop
        ldloc.1 ldc.i4.0 ldelem.i2 pop
        ldloc.1 ldc.i4.0 ldelem.u2 pop
        ldloc.1 ldc.i4.0 ldelem.i4 pop
        ldloc.1 ldc.i4.0 ldelem.u4 pop
        ldloc.1 ldc.i4.0 ldelem.i8 pop
        ldloc.1 ldc.i4.0 ldelem.i pop
        ldloc.1 ldc.i4.0 ldelem.r4 pop
        ldloc.1 ldc.i4.0 ldelem.r8 pop
        ldloc.1 ldc.i4.0 ldelem.ref pop
        ldloc.1 ldc.i4.0 ldc.i4.1 stelem.i
        ldloc.1 ldc.i4.0 ldc.i4.1 stelem.i1
        ldloc.1 ldc.i4.0 ldc.i4.1 stelem.i2
        ldloc.1 ldc.i4.0 ldc.i4.1 stelem.i4
        ldloc.1 ldc.i4.0 ldc.i8 1 stelem.i8
        ldloc.1 ldc.i4.0 ldc.r4 1 stelem.r4
        ldloc.1 ldc.i4.0 ldc.r8 1 stelem.r8
        ldloc.1 ldc.i4.0 ldnull stelem.ref
        ldloc.1 ldc.i4.0 ldelem [mscorlib]System.Int32 pop
        ldloc.1 ldc.i4.0 ldc.i4.1 stelem [mscorlib]System.Int32
        ldarg.2 mkrefany Pt stloc.2
        ldloc.2 refanyval Pt pop
        ldloc.2 refanytype pop
        ldtoken Pt pop
        ldtoken method !!0 class Gen`1<string>::Ident<int32>(!!0) pop
        ldtoken field int32 Ops::s_field pop
        ldloca.s v initobj Pt
        sizeof Pt pop
        ldarg.0 throw
    }

    .method public hidebysig static void Calls(object o) cil managed
    {
        .maxstack 8
        .locals init (int32 x, class Gen`1<int32> g)
        ldc.i4.1 call !!0 class Gen`1<string>::Ident<int32>(!!0) pop
        ldarg.0 callvirt instance string [mscorlib]System.Object::ToString() pop
        ldc.i4.1 ldc.i4.2 call vararg void Ops::VarArgs(int32, ..., int32)
        ldftn int32 Ops::Tiny(int32) pop
        ldarg.0 ldvirtftn instance string [mscorlib]System.Object::ToString() pop
        ldc.i4.5 ldftn int32 Ops::Tiny(int32) calli int32(int32) pop
        ldloca.s x constrained. [mscorlib]System.Int32 callvirt instance string [mscorlib]System.Object::ToString() pop
        ldc.i4.1 tail. call int32 Ops::Tiny(int32) pop
        call uint32 Ops::GetTickCount() pop
        ret
    }

    .method public hidebysig static void JumpTo(int32 a) cil managed
    {
        jmp int32 Ops::Tiny(int32)
    }

    .method public hidebysig static void Prefixes(native int p, native int q, int32 n) cil managed
    {
        .maxstack 4
        ldarg.0 ldarg.1 ldarg.2 unaligned. 1 cpblk
        ldarg.0 ldc.i4.0 ldarg.2 volatile. initblk
        ldarg.0 unaligned. 2 volatile. ldind.i4 pop
        ldarg.2 localloc pop
        ldc.i4.1 newarr [mscorlib]System.Object
        ldc.i4.0
        readonly. ldelema [mscorlib]System.Object pop
        ldarg.0
        .emitbyte 0xFE
        .emitbyte 0x19
        .emitbyte 0x01
        ldind.i4 pop
        ret
    }

    // Fat header (locals, > 64 bytes) with small and fat EH clauses: catch, filter, finally, fault, nested tries.
    .method public hidebysig static int32 Handlers(int32 a) cil managed
    {
        .maxstack 4
        .locals init (int32 r, object e)
        .try
        {
            .try
            {
                ldarg.0 ldc.i4.0 div stloc.0
                leave.s DONE1
            }
            catch [mscorlib]System.DivideByZeroException
            {
                stloc.1
                rethrow
            }
        DONE1:
            leave DONE2
        }
        filter
        {
            isinst [mscorlib]System.ArgumentException
            ldnull cgt.un
            endfilter
        }
        {
            pop
            ldc.i4.m1 stloc.0
            leave DONE2
        }
    DONE2:
        .try
        {
            ldarg.0 ldc.i4.1 add stloc.0
            leave.s DONE3
        }
        finally
        {
            ldloc.0 ldc.i4.2 mul stloc.0
            endfinally
        }
    DONE3:
        .try
        {
            ldarg.0 brtrue.s SKIP
            newobj instance void [mscorlib]System.Exception::.ctor() throw
        SKIP:
            leave BIGDONE
        }
        fault
        {
            ldc.i4.0 stloc.0
            endfault
        }
    BIGDONE:
        .try
        {
            // > 255 bytes inside the try: needs a fat EH clause.
            ldc.i8 1 pop ldc.i8 2 pop ldc.i8 3 pop ldc.i8 4 pop ldc.i8 5 pop ldc.i8 6 pop ldc.i8 7 pop ldc.i8 8 pop
            ldc.i8 1 pop ldc.i8 2 pop ldc.i8 3 pop ldc.i8 4 pop ldc.i8 5 pop ldc.i8 6 pop ldc.i8 7 pop ldc.i8 8 pop
            ldc.i8 1 pop ldc.i8 2 pop ldc.i8 3 pop ldc.i8 4 pop ldc.i8 5 pop ldc.i8 6 pop ldc.i8 7 pop ldc.i8 8 pop
            ldc.i8 1 pop ldc.i8 2 pop ldc.i8 3 pop ldc.i8 4 pop ldc.i8 5 pop ldc.i8 6 pop ldc.i8 7 pop ldc.i8 8 pop
            ldc.i8 1 pop ldc.i8 2 pop ldc.i8 3 pop ldc.i8 4 pop ldc.i8 5 pop ldc.i8 6 pop ldc.i8 7 pop ldc.i8 8 pop
            leave END
        }
        catch [mscorlib]System.Object
        {
            pop
            leave END
        }
    END:
        ldloc.0
        ret
    }
}

.data D_0001 = bytearray (00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F)
