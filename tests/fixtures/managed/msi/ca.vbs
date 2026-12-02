' VBScript custom action for the MSI fixture (Binary table stream, called as PgMain). Never run by the tests.
Function PgMain()
    Dim marker
    marker = "PG_MSI_VBSCRIPT_MARKER_c71d"
    Session.Property("PG_VBS_RESULT") = marker
    PgMain = 1 ' msiDoActionStatusSuccess
End Function
