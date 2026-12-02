' Semantic fixture, Visual Basic (in-box vbc and SDK vbc): integer overflow checks on by default (add.ovf ...),
' integer division \, Mod, Select Case ranges, For ... Step, Do loops, Exit / Continue, CInt banker's rounding,
' Catch ... When filters, VB array bounds (upper bound, not length). Cases: cases_sem_vb.txt.
Option Strict On
Option Explicit On
Option Compare Binary

Imports System

Namespace Peregrine
    Public Module SemVb
        Public Function VbAdd(a As Integer, b As Integer) As Integer
            Return a + b
        End Function

        Public Function VbMul(a As Long, b As Long) As Long
            Return a * b
        End Function

        Public Function VbSubU(a As UInteger, b As UInteger) As UInteger
            Return a - b
        End Function

        Public Function VbIntDiv(a As Integer, b As Integer) As Integer
            Return a \ b
        End Function

        Public Function VbMod(a As Integer, b As Integer) As Integer
            Return a Mod b
        End Function

        Public Function VbSelect(x As Integer) As Integer
            Select Case x
                Case 1 To 3
                    Return 10
                Case 5, 7
                    Return 20
                Case Is > 100
                    Return 30
                Case Is < -100
                    Return 40
                Case Else
                    Return -1
            End Select
        End Function

        Public Function VbSelectStr(s As String) As Integer
            Select Case s
                Case "red"
                    Return 1
                Case "green", "blue"
                    Return 2
                Case ""
                    Return 3
                Case Else
                    Return 0
            End Select
        End Function

        Public Function VbLoops(n As Integer) As Integer
            Dim s As Integer = 0
            For i As Integer = 1 To n Step 2
                If i = 9 Then Continue For
                s += i
                If s > 200 Then Exit For
            Next
            Dim k As Integer = n
            Do While k > 0
                k -= 3
                s += 1
            Loop
            Do
                k += 1
            Loop Until k >= 2
            Return s * 10 + k
        End Function

        Public Function VbDownTo(n As Integer) As Integer
            Dim s As Integer = 0
            For i As Integer = n To 0 Step -3
                s = s * 2 + i
            Next
            Return s
        End Function

        Public Function VbCInt(d As Double) As Integer
            Return CInt(d)
        End Function

        Public Function VbCLng(d As Double) As Long
            Return CLng(d)
        End Function

        Public Function VbCByte(x As Integer) As Integer
            Return CByte(x)
        End Function

        Public Function VbFix(d As Double) As Integer
            Return CInt(Math.Truncate(d))
        End Function

        Public Function VbTry(a As Integer, b As Integer) As Integer
            Dim log As Integer = 0
            Try
                log = 1
                Return a \ b
            Catch ex As DivideByZeroException When a > 0
                Return -1
            Catch ex As DivideByZeroException
                Return -2
            Catch ex As OverflowException
                Return -3
            Finally
                log = 99
            End Try
        End Function

        Public Function VbShift(a As Integer, s As Integer) As Integer
            Return (a << s) Xor (a >> s)
        End Function

        Public Function VbArr(n As Integer) As Integer
            Dim a(n) As Integer
            For i As Integer = 0 To n
                a(i) = i * i
            Next
            Dim s As Integer = 0
            For Each v As Integer In a
                s += v
            Next
            Return s + a.Length * 1000
        End Function

        Public Function VbBool(a As Integer, b As Integer) As Integer
            Dim r As Integer = 0
            If a > 0 AndAlso b \ a > 1 Then r += 1
            If a = 0 OrElse b Mod a = 0 Then r += 2
            If (a > b) Xor (b > 10) Then r += 4
            If Not (a < 0) And (b <> 5) Then r += 8
            Return r
        End Function

        Public Function VbStr(s As String, n As Integer) As String
            Dim r As String = ""
            For i As Integer = 1 To n
                r &= s & i.ToString()
            Next
            Return r
        End Function

        Public Function VbDouble(a As Double, b As Double) As Double
            Return a / b + Math.Floor(a) + a ^ 2
        End Function
    End Module
End Namespace
