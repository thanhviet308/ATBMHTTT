"use strict";

const byId = id => document.getElementById(id);
const stages = ["setup", "practice", "result"];
let existing = false;
let username = "";
let backupMode = false;
let codes = [];
const used = new Set();

function showStage(name) {
  stopClock();
  const current = stages.indexOf(name);
  for (const stage of stages) byId(stage).hidden = stage !== name;
  document.querySelectorAll(".steps li").forEach((step, index) => {
    step.classList.toggle("done", index < current);
    if (index === current) step.setAttribute("aria-current", "step");
    else step.removeAttribute("aria-current");
  });
  byId("restart").hidden = name === "setup";
  byId("enrollment").hidden = !codes.length;
  byId("enrollment").open = false;
  byId(name).querySelector("h2").focus({preventScroll: true});
  window.scrollTo(0, 0);
}

function errorFor(form, message = "", field) {
  byId(form + "-error").textContent = message;
  byId(form + "-form").querySelectorAll("input").forEach(input => input.removeAttribute("aria-invalid"));
  if (field) {
    field.setAttribute("aria-invalid", "true");
    field.focus();
  }
}

async function request(path, payload) {
  const response = await fetch("/api/" + path, payload ? {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(payload)
  } : {cache: "no-store"});
  if (response.status >= 500) throw new Error("Server error");
  return {status: response.status, data: await response.json()};
}

async function submit(form, action) {
  const controls = document.querySelectorAll(".stage:not([hidden]) button:not(:disabled), .stage:not([hidden]) input, #restart");
  const label = byId("submit-" + form);
  const original = label.textContent;
  errorFor(form);
  for (const control of controls) control.disabled = true;
  label.textContent = "Đang xử lý…";
  try {
    await action();
  } catch {
    errorFor(form, "Chưa nhận được kết quả. Kiểm tra kết nối với máy chủ Flask rồi thử lại.");
  } finally {
    label.textContent = original;
    for (const control of controls) control.disabled = false;
  }
}

function suggestName() {
  byId("username").value = "sinhvien_" + Math.floor(10000 + Math.random() * 90000);
  errorFor("account");
}

function accountMode(useExisting) {
  existing = useExisting;
  errorFor("account");
  byId("account-title").textContent = existing ? "Dùng tài khoản cũ" : "Tạo tài khoản thử";
  byId("account-hint").textContent = existing
    ? "Nhập tên đã tạo trên máy này. Bạn có thể lấy mã TOTP mới hoặc nhập mã dự phòng đã lưu."
    : "Chọn một tên bất kỳ. Hệ thống sẽ tạo khóa TOTP và 8 mã dự phòng cho tài khoản này.";
  byId("shuffle").hidden = existing;
  byId("submit-account").textContent = existing ? "Tiếp tục xác thực" : "Tạo tài khoản";
  byId("switch-label").textContent = existing ? "Chưa có tài khoản?" : "Đã có tài khoản?";
  byId("switch-mode").textContent = existing ? "Tạo tài khoản thử" : "Dùng tài khoản cũ";
}

byId("shuffle").onclick = suggestName;
byId("switch-mode").onclick = () => {
  accountMode(!existing);
  byId("username").select();
};
byId("account-form").onsubmit = event => {
  event.preventDefault();
  const field = byId("username");
  const name = field.value.trim();
  if (!name) return errorFor("account", "Hãy nhập tên tài khoản.", field);
  submit("account", async () => {
    const {status, data} = existing
      ? await request("debug_otp?username=" + encodeURIComponent(name))
      : await request("enroll", {username: name});
    if (status === 409) {
      errorFor("account", "Tên này đã được đăng ký. Chọn “Dùng tài khoản cũ” bên dưới hoặc đổi tên.");
      return;
    }
    if (status === 404) {
      errorFor("account", "Không tìm thấy tài khoản. Kiểm tra tên hoặc chọn “Tạo tài khoản thử”.");
      return;
    }
    if (status >= 400) throw new Error("Account unavailable");
    username = name;
    document.querySelectorAll("[data-username]").forEach(el => el.textContent = username);
    codes = data.backup_codes || [];
    byId("credentials").textContent = existing ? "" : data.secret_b32 + "\n\n" + data.otpauth_uri;
    renderCodes();
    practice(false, existing ? data : null);
    loadLogs();
  });
};

function reset() {
  username = "";
  codes = [];
  used.clear();
  document.querySelectorAll("[data-username]").forEach(el => el.textContent = "");
  byId("credentials").textContent = "";
  byId("verify-form").reset();
  byId("advanced").open = false;
  renderCodes();
  accountMode(false);
  suggestName();
  showStage("setup");
}

byId("guide-open").onclick = () => byId("guide").showModal();
byId("restart").onclick = () => {
  if (!codes.length) return reset();
  byId("leave").returnValue = "";
  byId("leave").showModal();
};
byId("leave").onclose = () => {
  if (byId("leave").returnValue === "change") reset();
};

function practice(backup, initialToken = null) {
  showStage("practice");
  method(backup, initialToken);
}

function method(backup, initialToken = null) {
  stopClock();
  backupMode = backup;
  errorFor("verify");
  byId("otp").value = "";
  byId("backup").value = "";
  byId("totp-method").setAttribute("aria-pressed", String(!backup));
  byId("backup-method").setAttribute("aria-pressed", String(backup));
  byId("totp-fields").hidden = byId("web-otp").hidden = backup;
  byId("backup-fields").hidden = byId("recovery").hidden = !backup;
  byId("submit-verify").textContent = backup ? "Dùng mã dự phòng" : "Xác thực mã";
  if (!backup) startClock(initialToken);
}

byId("totp-method").onclick = () => { if (backupMode) method(false); };
byId("backup-method").onclick = () => { if (!backupMode) method(true); };

// Refresh the displayed code at a window boundary. Never overwrite typed input.
let timer;
let clockVersion = 0;
let currentOtp = "";
let expiresAt = 0;

function stopClock() {
  clearTimeout(timer);
  clockVersion++;
  currentOtp = "";
  byId("digits").textContent = "••• •••";
  byId("progress").value = 0;
  byId("fill").disabled = true;
}

async function startClock(token = null) {
  stopClock();
  const version = clockVersion;
  byId("reload-otp").hidden = true;
  byId("fill").hidden = false;
  byId("countdown").textContent = "Đang lấy mã…";
  try {
    if (!token) {
      const response = await request("debug_otp?username=" + encodeURIComponent(username));
      token = response.data;
    }
    if (version !== clockVersion) return;
    if (!token.otp) throw new Error("No token");
    currentOtp = token.otp;
    expiresAt = Date.now() + token.remaining_ms;
    byId("digits").textContent = currentOtp.slice(0, 3) + " " + currentOtp.slice(3);
    byId("otp-hint").textContent = token.already_used
      ? "Bạn đã dùng mã này. Hãy chờ mã mới trước khi xác thực lại."
      : "Bấm “Điền mã” để đưa mã này vào ô xác thực, sau đó bấm “Xác thực mã”.";
    byId("fill").disabled = token.already_used;
    tick();
  } catch {
    if (version !== clockVersion) return;
    byId("otp-hint").textContent = "Kiểm tra kết nối với máy chủ Flask rồi thử lại.";
    byId("countdown").textContent = "Chưa lấy được mã.";
    byId("fill").hidden = true;
    byId("reload-otp").hidden = false;
  }
}

function tick() {
  const left = expiresAt - Date.now();
  if (left <= 0) return startClock();
  const seconds = Math.ceil(left / 1000);
  byId("progress").value = seconds;
  byId("countdown").textContent = "Đổi mã sau " + seconds + " giây";
  timer = setTimeout(tick, left - (seconds - 1) * 1000);
}

byId("reload-otp").onclick = () => startClock();
byId("fill").onclick = () => {
  if (Date.now() >= expiresAt) return startClock();
  byId("otp").value = currentOtp;
  errorFor("verify");
  byId("otp").focus();
};

function renderCodes() {
  const available = codes.filter(code => !used.has(code));
  byId("codes").replaceChildren();
  byId("saved-codes").replaceChildren();
  byId("copied").textContent = "";
  byId("copy-codes").hidden = !available.length;
  byId("code-hint").textContent = !codes.length
    ? "Nhập một mã đã lưu khi tạo tài khoản. Hệ thống không thể hiển thị lại các mã cũ."
    : available.length
      ? "Chọn một mã để điền. Còn " + available.length + " mã chưa dùng trong phiên này."
      : "Bạn đã dùng hết các mã trong danh sách. Hãy chuyển sang mã TOTP.";
  for (const code of codes) {
    const spent = used.has(code);
    const item = document.createElement(spent ? "del" : "button");
    item.textContent = code;
    if (spent) item.title = "Đã dùng";
    else item.onclick = () => {
      byId("backup").value = code;
      errorFor("verify");
      byId("backup").focus();
    };
    byId("codes").append(item);
    const saved = document.createElement(spent ? "del" : "span");
    saved.textContent = code;
    byId("saved-codes").append(saved);
  }
}

byId("copy-codes").onclick = async () => {
  try {
    await navigator.clipboard.writeText(codes.filter(code => !used.has(code)).join("\n"));
    byId("copied").textContent = "Đã sao chép.";
  } catch {
    byId("copied").textContent = "Chưa sao chép được. Hãy chọn và sao chép mã trong phần thông tin đăng ký.";
  }
};

byId("verify-form").onsubmit = event => {
  event.preventDefault();
  const field = byId(backupMode ? "backup" : "otp");
  const code = field.value.trim().replace(/\s/g, "").toUpperCase();
  const skew = byId("skew");
  if (backupMode && !/^[A-Z0-9]{4}-?[A-Z0-9]{4}$/.test(code)) {
    return errorFor("verify", "Nhập 8 ký tự theo dạng XXXX-XXXX.", field);
  }
  if (!backupMode && !/^[0-9]{6}$/.test(code)) {
    return errorFor("verify", "Nhập đủ 6 chữ số hoặc bấm “Điền mã”.", field);
  }
  const simulatedTime = new Date(Date.now() + Number(skew.value) * 1000);
  if (!backupMode && (!skew.validity.valid || !Number.isFinite(simulatedTime.getTime()))) {
    byId("advanced").open = true;
    return errorFor("verify", "Nhập số giây nguyên hợp lệ, chẳng hạn 0 hoặc 30.", skew);
  }
  const payload = backupMode
    ? {username, backup_code: code}
    : {username, otp_code: code, skew_sec: Number(skew.value)};
  submit("verify", async () => {
    const {data} = await request(backupMode ? "recover" : "verify", payload);
    if (typeof data.authenticated !== "boolean") throw new Error("Unexpected response");
    if (backupMode && (data.authenticated || data.reason === "BACKUP_CODE_ALREADY_USED")) {
      used.add(code.replace("-", "").replace(/^(.{4})/, "$1-"));
      renderCodes();
    }
    showResult(data);
    loadLogs();
  });
};

const reasons = {
  UNKNOWN_USER: ["Không tìm thấy tài khoản", "Hãy đổi tài khoản và kiểm tra lại tên đã đăng ký."],
  INVALID_OTP: ["Mã TOTP không khớp", "Kiểm tra lại độ lệch giờ và bấm “Điền mã” để lấy mã hiện tại trên trang."],
  REPLAY_DETECTED: ["Mã TOTP đã được dùng", "Hãy chờ trang web hiển thị mã mới rồi thử lại. Mỗi mã chỉ được chấp nhận một lần trong cùng chu kỳ."],
  INVALID_BACKUP_CODE: ["Mã dự phòng không khớp", "Kiểm tra mã đã lưu cho tài khoản này hoặc chọn một mã khác."],
  BACKUP_CODE_ALREADY_USED: ["Mã dự phòng đã được dùng", "Mỗi mã chỉ dùng được một lần. Hãy chọn mã khác."],
  ACCOUNT_LOCKED: ["Tài khoản đang tạm khóa", "Có quá nhiều lần xác thực thất bại."],
  IP_RATE_LIMITED: ["Kết nối đang bị giới hạn", "Có quá nhiều lần xác thực thất bại từ địa chỉ IP này."]
};

function showResult(data) {
  const ok = data.authenticated;
  const [title, hint] = reasons[data.reason] || ["Xác thực thất bại", "Hãy thử lại."];
  const wait = Math.ceil(data.retry_after || data.lock_duration || 0);
  const lockHint = wait ? " Thử lại sau khoảng " + wait + " giây." : " Hãy chờ hết thời gian tạm khóa.";
  byId("result").classList.toggle("failed", !ok);
  byId("result-title").textContent = ok ? "Xác thực thành công" : title;
  byId("result-message").textContent = ok
    ? backupMode
      ? "Mã dự phòng vừa dùng đã bị vô hiệu hóa. Tài khoản còn " + data.remaining_backup_codes + " mã dự phòng."
      : "Mã TOTP khớp với mã máy chủ tính được. Bạn đã hoàn thành lượt thực hành. Xem nhật ký bên dưới để đối chiếu."
    : hint + (data.locked ? lockHint : "");
  const blocked = ["ACCOUNT_LOCKED", "IP_RATE_LIMITED", "UNKNOWN_USER"].includes(data.reason);
  const steps = blocked ? ["Kiểm tra tài khoản và giới hạn số lần thử.", "Dừng trước khi đối chiếu mã."] : [
    backupMode ? "Đối chiếu mã với các mã dự phòng đã lưu dưới dạng băm." : "Tính mã từ khóa chung và thời gian của máy chủ.",
    ok ? (backupMode ? "Đánh dấu mã dự phòng đã dùng." : "Ghi nhận mã đã dùng. Độ lệch quan sát được là " + data.observed_skew_steps + " chu kỳ.")
       : "Từ chối yêu cầu và ghi nhận một lần thất bại."
  ];
  steps.push("Ghi kết quả vào nhật ký hoạt động.");
  byId("explanation").replaceChildren(...steps.map(text => {
    const li = document.createElement("li");
    li.textContent = text;
    return li;
  }));
  byId("response").textContent = JSON.stringify(data, null, 2);
  byId("response").parentElement.open = false;
  byId("again").querySelector("span").textContent = ok ? "Thực hành lại" : "Quay lại xác thực";
  byId("alternative").textContent = backupMode ? "Chuyển sang mã TOTP" : "Thử mã dự phòng";
  showStage("result");
}

byId("again").onclick = () => practice(backupMode);
byId("alternative").onclick = () => practice(!backupMode);

const events = {ENROLLMENT: "Tạo tài khoản", VERIFY_TOTP: "Xác thực TOTP", RECOVERY: "Dùng mã dự phòng"};
const outcomes = {
  SUCCESS: "Thành công", REJECT_UNKNOWN_USER: "Không có tài khoản",
  BLOCKED_ACCOUNT_LOCKED: "Tạm khóa", BLOCKED_IP_RATE_LIMITED: "Giới hạn IP",
  FAIL_INVALID_OTP: "Sai mã TOTP", FAIL_FORMAT: "Sai định dạng",
  BLOCKED_REPLAY: "Mã đã dùng", FAIL_INVALID_BACKUP: "Sai mã dự phòng",
  BLOCKED_REUSED_BACKUP: "Mã đã dùng"
};
let logs = [];
let expanded = false;
let logVersion = 0;

function renderLogs() {
  const rows = byId("rows");
  rows.replaceChildren();
  for (const entry of logs.slice(0, expanded ? logs.length : 5)) {
    const row = byId("row-template").content.cloneNode(true);
    const when = new Date(entry.timestamp * 1000);
    row.querySelector("time").dateTime = when.toISOString();
    row.querySelector("time").textContent = when.toLocaleString("vi-VN", {timeStyle: "medium", dateStyle: "short"});
    row.querySelector("strong").textContent = entry.username;
    row.querySelector(".event").textContent = events[entry.event_type] || entry.event_type;
    const outcome = row.querySelector(".outcome");
    outcome.textContent = outcomes[entry.outcome] || entry.outcome;
    outcome.classList.toggle("failed", entry.outcome !== "SUCCESS");
    row.querySelector("pre").textContent = [
      "#" + entry.id + " · " + entry.event_type + " · " + entry.outcome,
      entry.detail_masked, "SHA-256 · " + entry.entry_hash
    ].join("\n");
    rows.append(row);
  }
  byId("expand-logs").hidden = logs.length <= 5;
  byId("expand-logs").textContent = expanded ? "Thu gọn" : "Xem " + logs.length + " hoạt động gần nhất";
}

async function loadLogs() {
  const version = ++logVersion;
  const status = byId("integrity");
  byId("refresh").disabled = true;
  try {
    const {data} = await request("audit");
    if (version !== logVersion) return;
    logs = data.logs;
    status.classList.toggle("failed", !data.chain_valid);
    status.querySelector("span").textContent = data.chain_valid
      ? "Chuỗi băm hợp lệ" : "Chuỗi băm không khớp tại bản ghi #" + data.tampered_id;
    status.hidden = data.chain_valid && !logs.length;
    byId("history").hidden = !logs.length;
    byId("empty-log").hidden = !!logs.length;
    byId("empty-log").textContent = "Khi bạn tạo tài khoản hoặc xác thực, kết quả sẽ xuất hiện ở đây.";
    renderLogs();
  } catch {
    if (version !== logVersion) return;
    status.hidden = byId("history").hidden = true;
    byId("empty-log").hidden = false;
    byId("empty-log").textContent = "Không tải được nhật ký. Bấm “Làm mới” để thử lại.";
  } finally {
    if (version === logVersion) byId("refresh").disabled = false;
  }
}

byId("refresh").onclick = loadLogs;
byId("expand-logs").onclick = () => { expanded = !expanded; renderLogs(); };
suggestName();
loadLogs();
