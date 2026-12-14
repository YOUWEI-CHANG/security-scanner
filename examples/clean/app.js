// 乾淨範例
const { execFile } = require("child_process");

function render(el, userInput) {
  el.textContent = userInput;
}

function ping(host) {
  execFile("ping", ["-c", "1", host]);
}
