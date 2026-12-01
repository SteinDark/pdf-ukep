Option Explicit
On Error Resume Next
Dim verb, thumb, payload, store, cert, signer, data, cms
Dim request, boundThumb, partAt
If WScript.Arguments.Count <> 0 Then
    If WScript.Arguments.Count <> 1 Then Call Fail("input", "BAD_MODE")
    If WScript.Arguments(0) <> "batch" Then Call Fail("input", "BAD_MODE")
    boundThumb = ""
    Do Until WScript.StdIn.AtEndOfStream
        request = WScript.StdIn.ReadLine
        Call Check("input")
        partAt = InStr(request, "|")
        If partAt <> 41 Then Call Fail("input", "BAD_REQUEST")
        thumb = UCase(Left(request, 40))
        If Not IsHex(thumb) Then Call Fail("input", "BAD_THUMB")
        payload = Mid(request, 42)
        If Len(payload) = 0 Then Call Fail("input", "EMPTY_DATA")
        If boundThumb = "" Then
            Call OpenSigner(thumb)
            boundThumb = thumb
        ElseIf boundThumb <> thumb Then
            Call Fail("input", "WRONG_BATCH_CERTIFICATE")
        End If
        Call SignPayload(payload)
        WScript.StdOut.WriteLine "CMS|" & cms
        Call Check("output")
        request = ""
        payload = ""
        cms = ""
        Set data = Nothing
    Loop
    If boundThumb <> "" Then store.Close
    WScript.Quit 0
End If
verb = WScript.StdIn.ReadLine
Call Check("input")
thumb = WScript.StdIn.ReadLine
Call Check("input")
If verb <> "probe" And verb <> "sign" Then Call Fail("input", "BAD_MODE")
If Not IsHex(thumb) Then Call Fail("input", "BAD_THUMB")
If verb = "sign" Then
    payload = WScript.StdIn.ReadLine
    Call Check("input")
    If Len(payload) = 0 Then Call Fail("input", "EMPTY_DATA")
End If
Call OpenSigner(thumb)
If verb = "probe" Then
    Call CheckValidity()
    Call PrepareData()
    data.Content = "VGVzdA=="
    Call Check("set_content")
    store.Close
    WScript.StdOut.WriteLine "PROBE_OK"
    WScript.Quit 0
End If
Call SignPayload(payload)
store.Close
WScript.StdOut.WriteLine "CMS|" & cms
WScript.Quit 0

Sub OpenSigner(thumb)
    On Error Resume Next
    Set store = CreateObject("CAdESCOM.Store")
    Call Check("create_store")
    store.Open 2, "My", 0
    Call Check("open_store")
    Dim matchCount, entry, entries, entryThumb
    matchCount = 0
    Set entries = store.Certificates
    Call Check("cert_collection")
    For Each entry In entries
        entryThumb = entry.Thumbprint
        Call Check("read_thumbprint")
        If UCase(entryThumb) = UCase(thumb) Then
            Set cert = entry
            Call Check("save_cert")
            matchCount = matchCount + 1
        End If
    Next
    Call Check("finish_enumeration")
    If matchCount <> 1 Then Call Fail("find_certificate", "NOT_UNIQUE")
    If UCase(cert.Thumbprint) <> UCase(thumb) Then Call Fail("find_certificate", "WRONG_CERTIFICATE")
    Call Check("compare_thumbprint")
    Set signer = CreateObject("CAdESCOM.CPSigner")
    Call Check("create_signer")
    signer.Certificate = cert
    Call Check("select_certificate")
    signer.CheckCertificate = True
    Call Check("check_certificate")
    signer.Options = 0
    Call Check("set_signer_options")
End Sub

Sub CheckValidity()
    On Error Resume Next
    If Now < cert.ValidFromDate Or Now > cert.ValidToDate Then Call Fail("find_certificate", "CERTIFICATE_EXPIRED")
    Call Check("cert_time")
End Sub

Sub PrepareData()
    On Error Resume Next
    Set data = CreateObject("CAdESCOM.CadesSignedData")
    Call Check("create_signed_data")
    data.ContentEncoding = 1
    Call Check("content_encoding")
End Sub

Sub SignPayload(payload)
    On Error Resume Next
    Call CheckValidity()
    Call PrepareData()
    data.Content = payload
    Call Check("set_content")
    cms = data.SignCades(signer, 1, True, 0)
    Call Check("sign")
    cms = Replace(Replace(cms, vbCr, ""), vbLf, "")
    If Len(cms) = 0 Then Call Fail("sign", "NO_SIGNATURE")
End Sub

Sub Check(stepName)
    If Err.Number <> 0 Then Call Fail(stepName, Hex(Err.Number))
End Sub
Sub Fail(stepName, code)
    WScript.StdOut.WriteLine "ERROR|" & stepName & "|" & code
    WScript.Quit 1
End Sub
Function IsHex(value)
    Dim expression
    Set expression = New RegExp
    expression.Pattern = "^[0-9A-Fa-f]{40}$"
    IsHex = expression.Test(value)
End Function
