# Quantum Lens (0.34)

One question across everything you keep in Quantaquill. Lens searches your notes, your memory and the files you add, on this device, and every answer points to its source.

## What it reads
- **Journal**: every note, title and body.
- **Quantum Memory**: the things you asked the AI to remember, and your kept chats.
- **Files you add**: text files (.txt, .md, .csv, .json, .html and similar, up to 512 KB each, up to 20 at a time), or sealed `.qqf` files from the Vault, which are opened with your key in the page. Files are read in this tab only. They are not saved and are gone when you close the tab.

Each source can be switched off for a question.

## How it answers
1. **Gather.** Your Journal and Memory are already open in this tab after you unlock your key.
2. **Search.** Everything is cut into passages of about 600 characters, on sentence ends, and ranked with BM25 against the words of your question. The top four are shown, with the matching words marked.
3. **Answer.** Right away, the best sentences from those passages are shown word for word, each with its source number. If "Write an answer with the on-device AI" is on, the passages go to the on-device model with one rule: end every sentence with the number of its source. Each sentence is then checked against the source it cites (its words, and every number in it). If too little of the answer passes, it is not used and your own words stay on screen.

The Journal's question box now asks Lens.

## Privacy
The search runs in this browser. The AI is the same on-device model as Private AI. Nothing is uploaded and nothing goes on chain. Lens keeps no index: it searches again for each question.

## Limits
- Lens matches words, not meaning. Try the words you would have written.
- Text only for now: no PDFs, images or Word files.
- The model is small and can be wrong; the sources are what count.
- Anyone who unlocks your key on this device can use Lens.

Code: `src/lens.js`. Tests: `tests/lens.test.mjs`.
