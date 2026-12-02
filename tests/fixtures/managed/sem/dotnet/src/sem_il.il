// Semantic fixture, hand-written CIL (in-box ilasm): what compilers rarely emit. Exception filters and fault blocks,
// unsigned branches / compares on ints and floats, add.ovf.un / mul.ovf / conv.ovf.*.un, conv.r.un, tail. calls,
// ldarga + byref calls, localloc + initblk / cpblk, ldind.* widths, unaligned. / volatile., values left on the stack
// across blocks, switch tables with shared / repeated targets, ckfinite, dup, calli, value-type ops (initobj, ldobj,
// stobj, box / unbox.any). Cases: cases_sem_il.txt (tools/managed_fixtures/gen_sem_dotnet.ps1).
.assembly extern mscorlib { .publickeytoken = (B7 7A 5C 56 19 34 E0 89) .ver 4:0:0:0 }
.assembly sem_il { .ver 1:0:0:0 }
.module sem_il.dll

.class public sequential ansi sealed beforefieldinit Peregrine.SemIlPt extends [mscorlib]System.ValueType
{
    .field public int32 X
    .field public int64 Y
}

.class public auto ansi abstract sealed beforefieldinit Peregrine.SemIl extends [mscorlib]System.Object
{
    .method public hidebysig static int32 FilterSel(int32 a) cil managed
    {
        .maxstack 3
        .locals init (int32 r)
        .try
        {
            .try
            {
                ldarg.0
                ldc.i4.0
                bge.s NotNeg
                ldstr "neg"
                newobj instance void [mscorlib]System.ArgumentException::.ctor(string)
                throw
            NotNeg:
                ldc.i4.s 100
                ldarg.0
                div
                stloc.0
                leave.s Done
            }
            filter
            {
                isinst [mscorlib]System.ArgumentException
                ldnull
                cgt.un
                ldarg.0
                ldc.i4.s -10
                cgt
                and
                endfilter
            }
            {
                pop
                ldc.i4.m1
                stloc.0
                leave.s Done
            }
        }
        catch [mscorlib]System.Exception
        {
            pop
            ldc.i4.s -2
            stloc.0
            leave.s Done
        }
    Done:
        ldloc.0
        ret
    }

    .method public hidebysig static int32 Fault(int32 a) cil managed
    {
        .maxstack 2
        .locals init (int32 log)
        .try
        {
            .try
            {
                ldc.i4.1
                stloc.0
                ldarg.0
                brfalse.s Thr
                ldloc.0
                ldc.i4.s 10
                mul
                ldc.i4.2
                add
                stloc.0
                leave.s Out
            Thr:
                newobj instance void [mscorlib]System.InvalidOperationException::.ctor()
                throw
            }
            fault
            {
                ldloc.0
                ldc.i4.s 10
                mul
                ldc.i4.3
                add
                stloc.0
                endfault
            }
        }
        catch [mscorlib]System.InvalidOperationException
        {
            pop
            ldloc.0
            ldc.i4.s 10
            mul
            ldc.i4.4
            add
            stloc.0
            leave.s Out
        }
    Out:
        ldloc.0
        ret
    }

    .method public hidebysig static int32 UnsignedBranches(int32 a, int32 b) cil managed
    {
        .maxstack 8
        .locals init (int32 r)
        ldarg.0
        ldarg.1
        blt.un.s L1
        ldloc.0
        ldc.i4.1
        or
        stloc.0
    L1: ldarg.0
        ldarg.1
        bge.un L2
        ldloc.0
        ldc.i4.2
        or
        stloc.0
    L2: ldarg.0
        ldarg.1
        bgt.un.s L3
        ldloc.0
        ldc.i4.4
        or
        stloc.0
    L3: ldarg.0
        ldarg.1
        ble.un.s L4
        ldloc.0
        ldc.i4.8
        or
        stloc.0
    L4: ldarg.0
        ldarg.1
        bne.un.s L5
        ldloc.0
        ldc.i4.s 16
        or
        stloc.0
    L5: ldarg.0
        ldarg.1
        clt.un
        ldc.i4.5
        shl
        ldloc.0
        or
        ldarg.0
        ldarg.1
        cgt.un
        ldc.i4.6
        shl
        or
        ret
    }

    .method public hidebysig static int32 FloatBranches(float64 a, float64 b) cil managed
    {
        .maxstack 3
        .locals init (int32 r)
        ldarg.0
        ldarg.1
        blt.un.s F1
        ldloc.0
        ldc.i4.1
        or
        stloc.0
    F1: ldarg.0
        ldarg.1
        bge.un.s F2
        ldloc.0
        ldc.i4.2
        or
        stloc.0
    F2: ldarg.0
        ldarg.1
        bgt.un.s F3
        ldloc.0
        ldc.i4.4
        or
        stloc.0
    F3: ldarg.0
        ldarg.1
        ble.un.s F4
        ldloc.0
        ldc.i4.8
        or
        stloc.0
    F4: ldarg.0
        ldarg.1
        bne.un.s F5
        ldloc.0
        ldc.i4.s 16
        or
        stloc.0
    F5: ldarg.0
        ldarg.1
        clt.un
        ldc.i4.5
        shl
        ldloc.0
        or
        stloc.0
        ldarg.0
        ldarg.1
        cgt.un
        ldc.i4.6
        shl
        ldloc.0
        or
        stloc.0
        ldarg.0
        ldarg.1
        beq.s F6
        ldloc.0
        ldc.i4 128
        or
        stloc.0
    F6: ldarg.0
        ldarg.1
        clt
        ldc.i4.8
        shl
        ldloc.0
        or
        ret
    }

    .method public hidebysig static int32 OvfAddUn(int32 a, int32 b) cil managed
    {
        ldarg.0
        ldarg.1
        add.ovf.un
        ret
    }

    .method public hidebysig static int32 OvfSubUn(int32 a, int32 b) cil managed
    {
        ldarg.0
        ldarg.1
        sub.ovf.un
        ret
    }

    .method public hidebysig static int32 OvfMulUn(int32 a, int32 b) cil managed
    {
        ldarg.0
        ldarg.1
        mul.ovf.un
        ret
    }

    .method public hidebysig static int64 OvfMul64(int64 a, int64 b) cil managed
    {
        ldarg.0
        ldarg.1
        mul.ovf
        ret
    }

    .method public hidebysig static int64 OvfAdd64Un(int64 a, int64 b) cil managed
    {
        ldarg.0
        ldarg.1
        add.ovf.un
        ret
    }

    .method public hidebysig static int32 OvfConvU2Un(int32 a) cil managed
    {
        ldarg.0
        conv.ovf.u2.un
        ret
    }

    .method public hidebysig static int32 OvfConvI4Un(int32 a) cil managed
    {
        ldarg.0
        conv.ovf.i4.un
        ret
    }

    .method public hidebysig static int32 OvfConvI1(int64 a) cil managed
    {
        ldarg.0
        conv.ovf.i1
        ret
    }

    .method public hidebysig static int64 OvfConvI8Un(int64 a) cil managed
    {
        ldarg.0
        conv.ovf.i8.un
        ret
    }

    .method public hidebysig static int32 OvfConvU1Un64(int64 a) cil managed
    {
        ldarg.0
        conv.ovf.u1.un
        ret
    }

    .method public hidebysig static int32 OvfConvI4Dbl(float64 d) cil managed
    {
        ldarg.0
        conv.ovf.i4
        ret
    }

    .method public hidebysig static int64 OvfConvU8UnDbl(float64 d) cil managed
    {
        ldarg.0
        conv.ovf.u8.un
        ret
    }

    .method public hidebysig static float64 ConvRUn(int32 a) cil managed
    {
        ldarg.0
        conv.r.un
        conv.r8
        ret
    }

    .method public hidebysig static float64 ConvRUn64(int64 a) cil managed
    {
        ldarg.0
        conv.r.un
        conv.r8
        ret
    }

    .method public hidebysig static float32 ConvR4(int64 a) cil managed
    {
        ldarg.0
        conv.r4
        ret
    }

    .method public hidebysig static int64 ConvU4ToI8(int32 a) cil managed
    {
        ldarg.0
        conv.u4
        conv.u8
        ldarg.0
        conv.i8
        add
        ret
    }

    .method public hidebysig static int64 UnsignedArith64(int64 a, int64 b) cil managed
    {
        .maxstack 3
        ldarg.0
        ldarg.1
        div.un
        ldarg.0
        ldarg.1
        rem.un
        xor
        ldarg.0
        ldc.i4.3
        shr.un
        add
        ret
    }

    .method public hidebysig static int32 UnsignedArith32(int32 a, int32 b) cil managed
    {
        .maxstack 8
        ldarg.0
        ldarg.1
        div.un
        ldarg.0
        ldarg.1
        rem.un
        ldc.i4.s 16
        shl
        xor
        ldarg.0
        ldarg.1
        ldc.i4.s 31
        and
        shr.un
        add
        ret
    }

    .method public hidebysig static int64 TailFact(int64 n, int64 acc) cil managed
    {
        .maxstack 3
        ldarg.0
        ldc.i4.1
        conv.i8
        bgt.s Rec
        ldarg.1
        ret
    Rec:
        ldarg.0
        ldc.i4.1
        conv.i8
        sub
        ldarg.0
        ldarg.1
        mul
        tail.
        call int64 Peregrine.SemIl::TailFact(int64, int64)
        ret
    }

    .method public hidebysig static int32 TailEven(int32 n) cil managed
    {
        .maxstack 2
        ldarg.0
        brtrue.s More
        ldc.i4.1
        ret
    More:
        ldarg.0
        ldc.i4.1
        sub
        tail.
        call int32 Peregrine.SemIl::TailOdd(int32)
        ret
    }

    .method public hidebysig static int32 TailOdd(int32 n) cil managed
    {
        .maxstack 2
        ldarg.0
        brtrue.s More
        ldc.i4.0
        ret
    More:
        ldarg.0
        ldc.i4.1
        sub
        tail.
        call int32 Peregrine.SemIl::TailEven(int32)
        ret
    }

    .method private hidebysig static void Twice(int32& p) cil managed
    {
        ldarg.0
        ldarg.0
        ldind.i4
        ldc.i4.2
        mul
        stind.i4
        ret
    }

    .method public hidebysig static int32 Ldarga(int32 a, int32 b) cil managed
    {
        .maxstack 3
        ldarga.s a
        dup
        ldind.i4
        ldc.i4.5
        add
        stind.i4
        ldarga.s a
        call void Peregrine.SemIl::Twice(int32&)
        ldarg.1
        ldarg.0
        sub
        starg.s b
        ldarga.s b
        call void Peregrine.SemIl::Twice(int32&)
        ldarg.0
        ldc.i4 1000
        mul
        ldarg.1
        add
        ret
    }

    .method public hidebysig static int32 Blocks(int32 x) cil managed
    {
        .maxstack 4
        .locals init (native int src, native int dst)
        ldc.i4.s 16
        localloc
        stloc.0
        ldc.i4.s 16
        localloc
        stloc.1
        ldloc.0
        ldc.i4 0xAB
        ldc.i4.s 16
        initblk
        ldloc.1
        ldc.i4.0
        ldc.i4.s 16
        initblk
        ldloc.0
        ldarg.0
        stind.i4
        ldloc.0
        ldc.i4.8
        add
        ldarg.0
        ldc.i4.1
        add
        stind.i4
        ldloc.1
        ldloc.0
        ldc.i4.s 12
        cpblk
        ldloc.1
        ldind.i4
        ldloc.1
        ldc.i4.4
        add
        ldind.u1
        add
        ldloc.1
        ldc.i4.8
        add
        ldind.i4
        add
        ldloc.1
        ldc.i4.s 12
        add
        ldind.i4
        add
        ret
    }

    .method public hidebysig static int64 Ldind(int64 x) cil managed
    {
        .maxstack 4
        .locals init (native int p)
        ldc.i4.s 16
        localloc
        stloc.0
        ldloc.0
        ldarg.0
        stind.i8
        ldloc.0
        ldind.i1
        conv.i8
        ldloc.0
        ldc.i4.1
        add
        ldind.u1
        conv.u8
        ldc.i4.8
        shl
        add
        ldloc.0
        ldc.i4.2
        add
        ldind.i2
        conv.i8
        ldc.i4.s 16
        shl
        add
        ldloc.0
        ldc.i4.4
        add
        ldind.u2
        conv.u8
        ldc.i4.s 32
        shl
        add
        ldloc.0
        ldc.i4.4
        add
        ldind.u4
        conv.u8
        add
        ldloc.0
        ldc.i4.6
        add
        ldind.i4
        conv.i8
        xor
        ret
    }

    .method public hidebysig static int32 Prefixes(int32 x) cil managed
    {
        .maxstack 3
        .locals init (int64 buf, native int p)
        ldloca.s buf
        conv.u
        ldc.i4.1
        add
        stloc.1
        ldloc.1
        ldarg.0
        unaligned. 1
        stind.i4
        ldloc.1
        volatile.
        unaligned. 1
        ldind.i4
        ldloc.0
        conv.i4
        add
        ret
    }

    .method public hidebysig static int32 StackAcross(int32 a, int32 b) cil managed
    {
        .maxstack 3
        ldarg.1
        ldarg.0
        brtrue.s L1
        ldc.i4.3
        br.s L2
    L1: ldc.i4.4
    L2: add
        ldarg.0
        ldc.i4.0
        bge.s L3
        neg
    L3: ret
    }

    .method public hidebysig static int32 StackTernaryChain(int32 a) cil managed
    {
        .maxstack 3
        ldarg.0
        ldc.i4.s 10
        blt.s Small
        ldarg.0
        ldc.i4.s 100
        blt.s Mid
        ldc.i4.3
        br.s Join
    Mid:
        ldc.i4.2
        br.s Join
    Small:
        ldc.i4.1
    Join:
        dup
        mul
        ldarg.0
        add
        ret
    }

    .method public hidebysig static int32 ILSwitch(int32 x) cil managed
    {
        .maxstack 2
        ldarg.0
        ldc.i4.2
        sub
        switch (C0, C1, C0, C3, C1, Dflt, C3)
    Dflt:
        ldc.i4.m1
        ret
    C0: ldc.i4.s 10
        ret
    C1: ldarg.0
        ldc.i4.s 100
        mul
        ret
    C3: ldc.i4 1000
        ldarg.0
        add
        ret
    }

    .method public hidebysig static int32 SwitchLoop(int32 n) cil managed
    {
        .maxstack 3
        .locals init (int32 acc, int32 i)
    Top:
        ldloc.1
        ldarg.0
        bge.s Exit
        ldloc.1
        ldc.i4.3
        rem.un
        switch (A, B)
        ldloc.0
        ldc.i4.7
        add
        stloc.0
        br.s Next
    A:  ldloc.0
        ldc.i4.2
        mul
        stloc.0
        br.s Next
    B:  ldloc.0
        ldc.i4.1
        sub
        stloc.0
    Next:
        ldloc.1
        ldc.i4.1
        add
        stloc.1
        br.s Top
    Exit:
        ldloc.0
        ret
    }

    .method public hidebysig static float64 Ckfinite(float64 d) cil managed
    {
        ldarg.0
        ckfinite
        ldc.r8 2.0
        mul
        ret
    }

    .method public hidebysig static int32 Dup(int32 a) cil managed
    {
        ldarg.0
        dup
        mul
        dup
        add
        ret
    }

    .method private hidebysig static int32 Sq(int32 a) cil managed
    {
        ldarg.0
        ldarg.0
        mul
        ret
    }

    .method public hidebysig static int32 Calli(int32 a) cil managed
    {
        .maxstack 2
        ldarg.0
        ldftn int32 Peregrine.SemIl::Sq(int32)
        calli int32(int32)
        ldc.i4.1
        add
        ret
    }

    .method public hidebysig static int64 ValueOps(int32 a) cil managed
    {
        .maxstack 4
        .locals init (valuetype Peregrine.SemIlPt p, valuetype Peregrine.SemIlPt q, valuetype Peregrine.SemIlPt[] arr, object o)
        ldloca.s p
        initobj Peregrine.SemIlPt
        ldloca.s p
        ldarg.0
        stfld int32 Peregrine.SemIlPt::X
        ldloca.s p
        ldarg.0
        conv.i8
        ldc.i4.s 20
        shl
        stfld int64 Peregrine.SemIlPt::Y
        ldc.i4.2
        newarr Peregrine.SemIlPt
        stloc.2
        ldloc.2
        ldc.i4.1
        ldelema Peregrine.SemIlPt
        ldloca.s p
        ldobj Peregrine.SemIlPt
        stobj Peregrine.SemIlPt
        ldloc.2
        ldc.i4.1
        ldelem Peregrine.SemIlPt
        box Peregrine.SemIlPt
        stloc.3
        ldloc.3
        unbox.any Peregrine.SemIlPt
        stloc.1
        ldloca.s q
        ldfld int64 Peregrine.SemIlPt::Y
        ldloca.s q
        ldfld int32 Peregrine.SemIlPt::X
        conv.i8
        add
        ldloc.2
        ldc.i4.0
        ldelema Peregrine.SemIlPt
        ldfld int32 Peregrine.SemIlPt::X
        conv.i8
        add
        sizeof [mscorlib]System.Int64
        conv.i8
        add
        ret
    }

    .method public hidebysig static int32 CatchFinallyNest(int32 a) cil managed
    {
        .maxstack 3
        .locals init (int32 log)
        .try
        {
            ldc.i4.1
            stloc.0
            ldc.i4.s 100
            ldarg.0
            div
            pop
            leave.s Out
        }
        catch [mscorlib]System.DivideByZeroException
        {
            pop
            .try
            {
                ldloc.0
                ldc.i4.s 10
                mul
                ldc.i4.2
                add
                stloc.0
                leave.s InnerOut
            }
            finally
            {
                ldloc.0
                ldc.i4.s 10
                mul
                ldc.i4.3
                add
                stloc.0
                endfinally
            }
        InnerOut:
            leave.s Out
        }
    Out:
        ldloc.0
        ret
    }

    .method public hidebysig static int32 LeaveLoop(int32 n) cil managed
    {
        .maxstack 3
        .locals init (int32 i, int32 s)
    Top:
        ldloc.0
        ldarg.0
        bge.s Exit
        .try
        {
            ldloc.0
            ldc.i4.5
            bne.un.s NoBreak
            leave.s Exit
        NoBreak:
            ldloc.1
            ldloc.0
            add
            stloc.1
            leave.s Next
        }
        finally
        {
            ldloc.1
            ldc.i4.s 100
            add
            stloc.1
            endfinally
        }
    Next:
        ldloc.0
        ldc.i4.1
        add
        stloc.0
        br.s Top
    Exit:
        ldloc.1
        ret
    }

    .method public hidebysig static int32 StrNull(string s) cil managed
    {
        .maxstack 2
        ldarg.0
        brfalse.s Null
        ldarg.0
        callvirt instance int32 [mscorlib]System.String::get_Length()
        ret
    Null:
        ldc.i4.m1
        ret
    }

    .method public hidebysig static int32 ArrLen(int32[] a) cil managed
    {
        .maxstack 8
        ldarg.0
        ldlen
        conv.i4
        ldarg.0
        ldlen
        ldc.i4.1
        conv.u
        sub
        conv.ovf.i4.un
        add
        ret
    }

    .method public hidebysig static int32 ShiftWide(int32 a, int32 s) cil managed
    {
        .maxstack 8
        ldarg.0
        ldarg.1
        ldc.i4.s 31
        and
        shl
        ldarg.0
        conv.i8
        ldarg.1
        ldc.i4.s 63
        and
        shr
        conv.i4
        xor
        ret
    }

    .method public hidebysig static int32 Rethrow(int32 a) cil managed
    {
        .maxstack 2
        .locals init (int32 r)
        .try
        {
            .try
            {
                ldc.i4.s 10
                ldarg.0
                div
                stloc.0
                leave.s Done
            }
            catch [mscorlib]System.DivideByZeroException
            {
                pop
                ldc.i4.7
                stloc.0
                rethrow
            }
        }
        catch [mscorlib]System.ArithmeticException
        {
            pop
            ldloc.0
            ldc.i4.s 10
            mul
            stloc.0
            leave.s Done
        }
    Done:
        ldloc.0
        ret
    }
}
