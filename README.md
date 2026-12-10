# Tasks — a task manager for Standard Notes

A self-contained Standard Notes editor plugin that turns any note into a task manager.


## Security

- Tasks makes no network requests. Its Content-Security-Policy blocks network requests, images, fonts and frames from
  anywhere. The only outside files it loads are theme stylesheets supplied by Standard Notes, and with images and fonts
  blocked a stylesheet has no known way to send note text out.
- Tasks never contacts an AI. In Budget → Review, "Ask an AI to sort these" makes a list for you to copy into an AI
  chat yourself: merchant names, whether each is money in or out, and your category names (no dates, amounts or
  accounts). The answer you paste back is checked like any import and shown to you before anything is filed.
- Everything from outside is treated as untrusted: note text, imported files, theme stylesheets and messages from other
  frames. Nothing from them runs as code or is shown as HTML.
- A note that isn't a Tasks board, is damaged, or holds more than Tasks can keep opens read-only and is never saved
  over unless you choose to convert it.
- Every release first passes the tests in the `tests` folder (run them with `cd tests && npm ci && npm test`). The
  release notes list the SHA-256 of the released files, and a daily check compares the live site with the latest
  release.
