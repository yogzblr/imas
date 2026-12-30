change: v2: the ssh and winrm appdeploy actions are removed (the agent ships no tool for reaching other hosts), with their libraries, tests, example and CI workflow; windows_shell stays; CI now fails on a direct import of an SSH client, SFTP or WinRM package, and an SSH client stays linked through go-git; ready for review.
pr: 353
