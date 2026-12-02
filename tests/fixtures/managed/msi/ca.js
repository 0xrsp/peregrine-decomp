// JScript custom action for the MSI fixture (Binary table stream, called as pgMain). Never run by the tests.
function pgMain() {
    var marker = "PG_MSI_JSCRIPT_MARKER_0a9e";
    Session.Property("PG_JS_RESULT") = marker;
    return 1; // msiDoActionStatusSuccess
}
