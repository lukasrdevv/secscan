# VHS tape — generate with: vhs assets/demo/secscan-tui.tape
# https://github.com/charmbracelet/vhs
Output assets/demo/secscan-tui.gif
Set Shell bash
Set FontSize 14
Set Width 1200
Set Height 700
Set TypingSpeed 40ms

Hide
Type "cd /tmp && rm -rf secscan-tui-demo && mkdir secscan-tui-demo && cd secscan-tui-demo"
Enter
Type "printf 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n' > leak.env"
Enter
Type "printf 'app.use(cors({ origin: \"*\", credentials: true }));\n' > server.js"
Enter
# Skip first-run wizard by writing a minimal config if the path is writable;
# otherwise the tape assumes SECSCAN_SKIP_WIZARD is not required and uses ui after config.
Type "mkdir -p \"$HOME/.config/secscan\" && printf 'initialized = true\ntheme = \"dark\"\ndefault_tool = \"generic\"\n' > \"$HOME/.config/secscan/config.toml\""
Enter
Show

Type "secscan ui ."
Enter
Sleep 1.5s
# Full scan (third menu item): Down Down Enter
Down
Down
Enter
Sleep 3s
# Move and open detail briefly
Down
Sleep 800ms
Type "?"
Sleep 1.5s
Escape
Sleep 500ms
Type "q"
Sleep 500ms
