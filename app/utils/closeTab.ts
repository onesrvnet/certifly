/**
 * Closes the tab the CLI opened, a moment after its question was answered. Browsers only allow it
 * for a tab that has shown no other page before, so the page still says that it can be closed.
 */
export function closeTabSoon() {
  setTimeout(() => window.close(), 1200)
}
