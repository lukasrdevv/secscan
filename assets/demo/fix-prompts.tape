# VHS tape — generate with: vhs assets/demo/fix-prompts.tape
Output assets/demo/fix-prompts.gif
Set Shell bash
Set FontSize 14
Set Width 1200
Set Height 700
Set TypingSpeed 40ms

Hide
Type "cd /tmp && rm -rf fixdemo && mkdir fixdemo && cd fixdemo"
Enter
Type "printf 'export const key = \"sk-abcdefghijklmnopqrstuvwxyzABCD\";\n' > openai.ts"
Enter
Show

Type "secscan secrets . --fail-on low"
Enter
Sleep 2s

Type "ID=$(secscan secrets . --format json --fail-on low | sed -n 's/.*\"id\": \"\\([a-f0-9]*\\)\".*/\\1/p' | head -1) && echo id=$ID && secscan fix $ID --source secrets --path ."
Enter
Sleep 2.5s

Type "echo '→ paste the prompt into Cursor / Claude / your coding AI'"
Enter
Sleep 1.5s
