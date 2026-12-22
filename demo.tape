# Charmbracelet VHS tape for recording the DevSweep README demo GIF
# Run: vhs demo.tape

Output assets/demo.gif
Require devsweep

Set Shell "bash"
Set FontSize 14
Set Width 1320
Set Height 820
Set Theme "TokyoNight"
Set TypingSpeed 45ms

Type "devsweep ~/projects --dry-run"
Enter
Sleep 2.5s

# Navigate down and mark safe trash / archive items
Type "j"
Sleep 400ms
Type " "
Sleep 500ms
Type "j"
Sleep 400ms
Type "a"
Sleep 600ms

# Filter by Python category [3], then return to All [1]
Type "3"
Sleep 1.0s
Type "1"
Sleep 800ms

# Live search filter
Type "/"
Type "node"
Sleep 900ms
Escape
Sleep 500ms

# Cycle through live themes
Type "T"
Sleep 900ms
Type "T"
Sleep 900ms

# Open Execution Review Modal (dry-run mode)
Type "x"
Sleep 1.8s
Escape
Sleep 600ms

Type "q"
Sleep 400ms
