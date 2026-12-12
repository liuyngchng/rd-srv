const form = document.getElementById('f');
const fileInput = document.getElementById('file');
const bar = document.getElementById('bar');
const prog = document.getElementById('prog');
const msg = document.getElementById('msg');
const logBox = document.getElementById('log');
const qbox = document.getElementById('qbox');
const qlist = document.getElementById('qlist');
const uploadingBox = document.getElementById('uploading');
const activeName = document.getElementById('active-name');
const activeDetail = document.getElementById('active-detail');
const qcount = document.getElementById('qcount');
const upBox = document.getElementById('up');
const expireBox = document.getElementById('expire');

const setProgress = (file, loaded) => {
  const p = Math.min(100, Math.round(loaded / file.size * 100));
  bar.style.width = p + '%';
  return p;
};

// 服务端连接断开时，在页面内提示并给出“重新连接”链接，而不是让浏览器整页报错。
const showUp = () => {
  if (!upBox) return;
  const a = document.createElement('a');
  a.href = location.pathname;
  a.textContent = '重新连接';
  upBox.textContent = '服务端连接已断开（上传/下载会失败）— ';
  upBox.appendChild(a);
};

const esc = s => String(s).replace(/[&<>"']/g, c => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[c]));

// 根据服务端返回的失效时刻，在页面顶部显示实时倒计时 "HH:mm:ss 后将失效"。
const renderExpire = (expiresAt) => {
  if (!expireBox) return;
  if (!expiresAt) { expireBox.textContent = ''; return; }
  const tick = () => {
    const remain = Math.floor(expiresAt - Date.now() / 1000);
    if (remain <= 0) {
      expireBox.textContent = '服务即将失效';
      return;
    }
    const h = String(Math.floor(remain / 3600)).padStart(2, '0');
    const m = String(Math.floor((remain % 3600) / 60)).padStart(2, '0');
    const s = String(remain % 60).padStart(2, '0');
    expireBox.textContent = `${h}:${m}:${s} 后将失效`;
  };
  tick();
  setInterval(tick, 1000);
};

const loadInfo = async () => {
  try {
    const res = await fetch('/info', { cache: 'no-store', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
    if (!res.ok) return;
    const info = await res.json();
    renderExpire(info.expiresAt);
  } catch (e) { /* 忽略，保持页面原有行为 */ }
};

// 用 AJAX 拉取文件列表并渲染，整页不做任何自动刷新。
const renderList = async () => {
  const tb = document.getElementById('flist');
  try {
    const res = await fetch('/list', { cache: 'no-store', headers: { 'X-Requested-With': 'XMLHttpRequest' } });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const list = await res.json();
    tb.innerHTML = list.map(f => {
      const dl = '/files/' + encodeURIComponent(f.name);
      return `<tr><td>${esc(f.name)}</td><td>${fmtSize(f.size)}</td><td><a href="${esc(dl)}" download>下载</a></td></tr>`;
    }).join('');
  } catch (e) {
    tb.innerHTML = '';
    showUp();
  }
};
document.getElementById('refresh').onclick = renderList;

const fmtSpeed = s => {
  s = s || 0;
  if (s < 1024) return s.toFixed(0) + ' B/s';
  if (s < 1048576) return (s / 1024).toFixed(1) + ' KB/s';
  return (s / 1048576).toFixed(1) + ' MB/s';
};

const fmtSize = n => {
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  if (n < 1073741824) return (n / 1048576).toFixed(1) + ' MB';
  return (n / 1073741824).toFixed(2) + ' GB';
};

const fmtETA = s => {
  if (!isFinite(s) || s <= 0) return '';
  s = Math.round(s);
  if (s < 60) return s + ' 秒';
  if (s < 3600) return Math.floor(s / 60) + ' 分 ' + Math.round(s % 60) + ' 秒';
  return Math.floor(s / 3600) + ' 小时 ' + Math.round((s % 3600) / 60) + ' 分';
};

// 上传队列：一次只传一个文件，其余按提交顺序排队。
// 不管是一次选多个文件，还是上传过程中再次提交，都进入同一队列串行执行。
// 队列会持久化到 IndexedDB，刷新页面（包括 Ctrl+F5）后能恢复并断点续传。
let currentXhr = null;
let stopRequested = false;
let queueRunning = false;
const uploadQueue = []; // 排队中的文件项（等待上传）
let activeItem = null;  // 正在上传的文件项（含 File 数据，用于刷新后恢复）
let itemSeq = 0;

// 队列项：{ id, name, size, file, resume }。name/size 单独保存，避免从
// IndexedDB 读回的对象退化（部分浏览器可能把 File 还原成 Blob 而丢失 name）。
const makeItem = (file) => ({
  id: (Date.now().toString(36) + '-' + (++itemSeq) + '-' + Math.random().toString(36).slice(2, 8)),
  name: file.name,
  size: file.size,
  file,
});

// ---- IndexedDB 持久化（Blob/File 可结构化克隆，浏览器会落盘而非常驻内存）----
const IDB_NAME = 'rd-upload';
const IDB_STORE = 'state';
const IDB_KEY = 'queue';

const idbOpen = () => new Promise((resolve, reject) => {
  const req = indexedDB.open(IDB_NAME, 1);
  req.onupgradeneeded = () => {
    if (!req.result.objectStoreNames.contains(IDB_STORE)) req.result.createObjectStore(IDB_STORE);
  };
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});

const idbGet = async (key) => {
  const db = await idbOpen();
  return new Promise((resolve, reject) => {
    const req = db.transaction(IDB_STORE).objectStore(IDB_STORE).get(key);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
};

const idbPut = async (key, value) => {
  const db = await idbOpen();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, 'readwrite');
    tx.objectStore(IDB_STORE).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
    tx.onabort = () => reject(tx.error);
  });
};

// 把当前内存中的队列快照写入 IndexedDB；失败不影响上传本身。
const persistQueue = async () => {
  try {
    await idbPut(IDB_KEY, { active: activeItem, pending: uploadQueue.slice() });
  } catch (e) { /* 忽略持久化失败 */ }
};

// “上传队列”只显示等待中的文件；正在上传的文件单独进入“上传中”区（带进度条）。
const qItems = [];

function renderQueue() {
  if (!qbox || !qlist) return;
  if (qItems.length === 0) {
    qbox.style.display = 'none';
    qlist.innerHTML = '';
    return;
  }
  qbox.style.display = 'block';
  if (qcount) qcount.textContent = `（${qItems.length} 个排队中）`;
  qlist.innerHTML = qItems.map(it =>
    `<li><span class="q-status q-wait">排队中</span>` +
    `<span>${esc(it.name)}</span>` +
    `<span class="q-size">${fmtSize(it.size)}</span></li>`
  ).join('');
}

function addQueueItem(item) {
  qItems.push(item);
  renderQueue();
}

function removeQueueItem(item) {
  const i = qItems.findIndex(x => x.id === item.id);
  if (i >= 0) qItems.splice(i, 1);
  renderQueue();
}

// 显示/更新“上传中”区：文件名 + 进度条 + 详情文字。
function showActive(item, loaded) {
  if (!uploadingBox) return;
  uploadingBox.style.display = 'block';
  if (activeName) activeName.textContent = item.name;
  const p = Math.min(100, Math.round(loaded / item.size * 100));
  bar.style.width = p + '%';
  if (activeDetail) activeDetail.textContent = `已完成 ${p}% · ${fmtSize(loaded)} / ${fmtSize(item.size)}`;
}

function hideActive() {
  if (!uploadingBox) return;
  uploadingBox.style.display = 'none';
  if (activeName) activeName.textContent = '';
  if (activeDetail) activeDetail.textContent = '';
  bar.style.width = '0%';
}

// 停止按钮：中止当前上传，并清空排队中的任务。
document.getElementById('stop').onclick = () => {
  stopRequested = true;
  uploadQueue.length = 0;
  qItems.length = 0;
  activeItem = null;
  renderQueue();
  persistQueue();
  if (currentXhr) {
    currentXhr.abort();
    currentXhr = null;
  }
};
function logLine(text) {
  if (!logBox) return;
  const li = document.createElement('li');
  li.textContent = text;
  logBox.appendChild(li);
}

// 串行消费队列：上一个文件完成后才取下一个。
async function drainUploadQueue() {
  if (queueRunning) return;
  queueRunning = true;
  try {
    // 优先续传刷新前正在上传的文件
    if (activeItem) {
      const it = activeItem;
      showActive(it, 0);
      await uploadFile(it);
      hideActive();
      activeItem = null;
      await persistQueue();
    }
    while (uploadQueue.length > 0 && !stopRequested) {
      const it = uploadQueue.shift();
      removeQueueItem(it);      // 从“排队中”移出
      activeItem = it;
      await persistQueue();     // 先落盘再开始传，刷新后能恢复
      showActive(it, 0);        // 进入“上传中”区
      await uploadFile(it);
      hideActive();
      activeItem = null;
      await persistQueue();
    }
  } finally {
    queueRunning = false;
  }
  if (stopRequested) {
    // 停止后丢弃剩余任务；标志保留到下次提交时再复位。
    uploadQueue.length = 0;
    qItems.length = 0;
    activeItem = null;
    renderQueue();
    hideActive();
    await persistQueue();
    return;
  }
  if (uploadQueue.length === 0 && !activeItem) {
    msg.textContent = '全部上传完成';
    renderList();
  }
}

function enqueueUpload(file) {
  const item = makeItem(file);
  addQueueItem(item);
  uploadQueue.push(item);
  persistQueue();
  drainUploadQueue();
}

const uploadFile = async (item) => {
  const file = item.file;
  const name = item.name;
  const size = item.size;
  // 先查服务端已有大小，判断是否续传
  let serverSize = 0;
  try {
    serverSize = await new Promise((resolve) => {
      const h = new XMLHttpRequest();
      h.open('HEAD', '/upload?name=' + encodeURIComponent(name));
      h.onload = () => {
        const v = parseInt(h.getResponseHeader('X-Offset') || '0', 10);
        resolve(isFinite(v) && v > 0 ? v : 0);
      };
      h.onerror = () => resolve(0);
      h.send();
    });
  } catch (e) { serverSize = 0; }
  // 服务端已有且小于本文件大小 => 续传；刷新恢复的任务若服务端已完整，则跳过；
  // 其余情况（包括用户重新选择同名文件）从头覆盖上传。
  let offset = 0;
  if (serverSize > 0 && serverSize < size) {
    offset = serverSize;
  } else if (item.resume && serverSize >= size) {
    logLine(`${name} 已完整上传，跳过`);
    return;
  }
  const p0 = setProgress(file, offset);
  if (activeDetail) activeDetail.textContent = (offset > 0 ? `检测到已上传 ${offset} 字节，续传 · ` : '') + `已完成 ${p0}% · ${fmtSize(offset)} / ${fmtSize(size)}`;
  const start = Date.now();
  let lastLoaded = 0, lastTime = start, smoothSpeed = 0;
  const xhr = new XMLHttpRequest();
  currentXhr = xhr;
  await new Promise((resolve, reject) => {
    xhr.open('POST', '/upload?name=' + encodeURIComponent(name) + '&offset=' + offset);
    xhr.setRequestHeader('X-Requested-With', 'XMLHttpRequest');
    xhr.upload.onprogress = (ev) => {
      if (!ev.lengthComputable) return;
      const loaded = offset + ev.loaded;
      const p = setProgress(file, loaded);
      const now = Date.now(), dt = now - lastTime;
      if (dt > 200) {
        const inst = (ev.loaded - lastLoaded) / (dt / 1000);
        // 平滑速度：新采样占 0.3，旧值占 0.7，避免瞬时抖动导致 ETA 跳变
        smoothSpeed = smoothSpeed ? 0.7 * smoothSpeed + 0.3 * inst : inst;
        lastLoaded = ev.loaded; lastTime = now;
        const remain = size - loaded;
        const eta = fmtETA(remain / smoothSpeed);
        if (activeDetail) activeDetail.textContent = `已完成 ${p}% · ${fmtSize(loaded)} / ${fmtSize(size)} · ${fmtSpeed(smoothSpeed)}${eta ? ' · 预计还需要 ' + eta : ''}`;
      }
    };
    xhr.onload = () => xhr.status >= 200 && xhr.status < 300 ? resolve() : reject(new Error('HTTP ' + xhr.status));
    xhr.onerror = () => reject(new Error('网络中断，重新上传可续传'));
    xhr.onabort = () => reject(new Error('已停止'));
    xhr.send(file.slice(offset));
  }).then(() => {
    if (currentXhr === xhr) currentXhr = null;
    const elapsed = (Date.now() - start) / 1000;
    logLine(`${name} 上传完成 (用时 ${fmtETA(elapsed)})`);
    renderList(); // 每个文件传完立即刷新“已上传文件”列表
  }).catch(err => {
    if (currentXhr === xhr) currentXhr = null;
    if (err && err.message === '已停止') {
      logLine(`${name} 已停止上传`);
    } else {
      logLine(`${name} 上传失败: ${err.message}`);
      showUp();
    }
  });
};

// 页面加载时恢复上次未完成的队列（含正在上传的文件），并自动续传。
async function restoreQueue() {
  let state = null;
  try { state = await idbGet(IDB_KEY); } catch (e) { state = null; }
  if (!state) return;
  const pending = Array.isArray(state.pending)
    ? state.pending.filter(it => it && it.file instanceof Blob)
    : [];
  uploadQueue.length = 0;
  qItems.length = 0;
  for (const it of pending) {
    it.resume = true;
    uploadQueue.push(it);
    qItems.push(it);
  }
  if (state.active && state.active.file instanceof Blob) {
    state.active.resume = true;
    activeItem = state.active;
  }
  renderQueue();
  if (activeItem || uploadQueue.length > 0) {
    drainUploadQueue();
  }
}

form.onsubmit = (e) => {
  e.preventDefault();
  if (!fileInput.files.length) return;
  stopRequested = false;
  for (const file of fileInput.files) {
    enqueueUpload(file);
  }
};

// 断网时立即提示；恢复后可直接点“重新连接”或重试上传（支持断点续传）。
window.addEventListener('offline', showUp);
loadInfo();
renderList();
restoreQueue();
