// Holds this page's scan results so the background can restore them after the browser stops it.
let state = null;
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || sender.tab) return false;
  if (message.type === "store") {
    state = message.state;
    sendResponse(true);
  } else if (message.type === "restore") sendResponse(state);
  return false;
});
