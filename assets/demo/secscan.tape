# VHS tape — generate with: vhs assets/demo/secscan.tape
# https://github.com/charmbracelet/vhs
Output assets/demo/secscan.gif
Set Shell bash
Set FontSize 14
Set Width 1200
Set Height 700
Set TypingSpeed 45ms

Hide
Type "cd /tmp && rm -rf demo && mkdir demo && cd demo"
Enter
Type "printf 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n' > leak.env"
Enter
Type "printf 'app.use(cors({ origin: \"*\", credentials: true }));\n' > server.js"
Enter
Show

Type "secscan secrets . --format table"
Enter
Sleep 2s

Type "secscan web . --format table"
Enter
Sleep 2.5s

Type "secscan rules | head -n 20"
Enter
Sleep 1.5s
