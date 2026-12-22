# Retake the README recording with: vhs docs/demo.tape
Output docs/demo.gif

Set Shell "bash"
Set FontSize 15
Set Width 1280
Set Height 420
Set Padding 20
Set TypingSpeed 45ms
Set Theme "Dark+"

Hide
Type "uv sync -q && export PS1='$ ' && alias dontrun='uv run -q dontrun' && clear"
Enter
Sleep 2s
Show

Type "dontrun demo"
Sleep 400ms
Enter
Sleep 4s
Type "echo $?"
Enter
Sleep 3s
