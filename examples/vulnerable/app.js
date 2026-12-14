// 虛構的脆弱範例（僅供測試掃描規則）
const { exec } = require("child_process");

function render(el, userInput) {
  el.innerHTML = userInput;
}

function run(code) {
  return eval(code);
}

function ping(host) {
  exec(`ping -c 1 ${host}`);
}
