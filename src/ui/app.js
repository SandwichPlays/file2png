import { sanitizeFileName } from '../core/envelope.js';
import { chooseBestBpc, maxStegoCapacity } from '../core/stego.js';
import { probePngEncryption } from '../core/stream.js';

const MAX_WORKERS = Math.min(4, Math.max(1, navigator.hardwareConcurrency || 2));
const STREAM_DISK_THRESHOLD = 256 * 1024 * 1024;
const PREVIEW_BLOB_LIMIT = 64 * 1024 * 1024;

const state = {
    tab: 'convert',
    compression: 'auto',
    password: '',
    hideMethod: 'auto',
    bpc: 2,
    nextId: 1,
    convertJobs: [],
    extractJobs: [],
    convertBatch: [],
    extractBatch: [],
    convertBusy: false,
    extractBusy: false,
    convertCancel: false,
    extractCancel: false,
    carrier: null, // { file, url, width, height }
    secret: null,  // { file }
    hideBusy: false,
    hideWorker: null,
    hideAbortDisk: null,
    hideResult: null, // { blob, url, result, durationMs, diskSaved }
    previewTarget: null,
};

const activeWorkers = new Map();
const activeCleanups = new Map();

const themeToggle = document.getElementById('theme-toggle');
const tabs = Array.from(document.querySelectorAll('.tab'));
const panels = {
    convert: document.getElementById('panel-convert'),
    hide: document.getElementById('panel-hide'),
    extract: document.getElementById('panel-extract'),
};
const compressionOption = document.getElementById('compression-option');
const hideOnlyOptions = document.getElementById('hide-only-options');
const lsbDepthOption = document.getElementById('lsb-depth-option');
const optPassword = document.getElementById('opt-password');
const pwToggle = document.getElementById('pw-toggle');
const dragOverlay = document.getElementById('drag-overlay');
const toastEl = document.getElementById('toast');

const convertDrop = document.getElementById('convert-drop');
const convertInput = document.getElementById('convert-input');
const convertQueueBox = document.getElementById('convert-queue-box');
const convertCount = document.getElementById('convert-count');
const convertList = document.getElementById('convert-list');
const convertSummary = document.getElementById('convert-summary');
const convertRun = document.getElementById('convert-run');
const convertCancel = document.getElementById('convert-cancel');
const convertSaveAll = document.getElementById('convert-save-all');
const convertClear = document.getElementById('convert-clear');
const convertBatchBox = document.getElementById('convert-batch-progress');
const convertBatchLabel = document.getElementById('convert-batch-label');
const convertBatchPct = document.getElementById('convert-batch-pct');
const convertBatchFill = document.getElementById('convert-batch-fill');

const extractDrop = document.getElementById('extract-drop');
const extractInput = document.getElementById('extract-input');
const extractQueueBox = document.getElementById('extract-queue-box');
const extractCount = document.getElementById('extract-count');
const extractList = document.getElementById('extract-list');
const extractSummary = document.getElementById('extract-summary');
const extractRun = document.getElementById('extract-run');
const extractCancel = document.getElementById('extract-cancel');
const extractSaveAll = document.getElementById('extract-save-all');
const extractClear = document.getElementById('extract-clear');
const extractBatchBox = document.getElementById('extract-batch-progress');
const extractBatchLabel = document.getElementById('extract-batch-label');
const extractBatchPct = document.getElementById('extract-batch-pct');
const extractBatchFill = document.getElementById('extract-batch-fill');

const carrierDrop = document.getElementById('carrier-drop');
const carrierInput = document.getElementById('carrier-input');
const carrierClear = document.getElementById('carrier-clear');
const carrierEmpty = document.getElementById('carrier-empty');
const carrierFilled = document.getElementById('carrier-filled');
const carrierThumb = document.getElementById('carrier-thumb');
const carrierName = document.getElementById('carrier-name');
const carrierDims = document.getElementById('carrier-dims');

const secretDrop = document.getElementById('secret-drop');
const secretInput = document.getElementById('secret-input');
const secretClear = document.getElementById('secret-clear');
const secretEmpty = document.getElementById('secret-empty');
const secretFilled = document.getElementById('secret-filled');
const secretName = document.getElementById('secret-name');
const secretSize = document.getElementById('secret-size');

const capacityBox = document.getElementById('capacity-box');
const capacityLabel = document.getElementById('capacity-label');
const capacityBadge = document.getElementById('capacity-badge');
const capacityFill = document.getElementById('capacity-fill');
const hideRun = document.getElementById('hide-run');
const hideCancel = document.getElementById('hide-cancel');
const hideStatus = document.getElementById('hide-status');
const hideProgressBox = document.getElementById('hide-progress-box');
const hideProgressLabel = document.getElementById('hide-progress-label');
const hideProgressPct = document.getElementById('hide-progress-pct');
const hideProgressFill = document.getElementById('hide-progress-fill');
const hideResultCard = document.getElementById('hide-result');
const hidePreviewBtn = document.getElementById('hide-preview-btn');
const hideResultThumb = document.getElementById('hide-result-thumb');
const hideResultName = document.getElementById('hide-result-name');
const hideResultMethod = document.getElementById('hide-result-method');
const hideResultEnc = document.getElementById('hide-result-enc');
const hideResultMeta = document.getElementById('hide-result-meta');
const hideSave = document.getElementById('hide-save');

const previewDialog = document.getElementById('preview-dialog');
const previewTitle = document.getElementById('preview-title');
const previewImg = document.getElementById('preview-img');
const previewDims = document.getElementById('preview-dims');
const previewSize = document.getElementById('preview-size');
const previewHash = document.getElementById('preview-hash');
const previewClose = document.getElementById('preview-close');
const previewCopy = document.getElementById('preview-copy');
const previewSave = document.getElementById('preview-save');

let toastTimer = null;
function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('show'), 3200);
}

function friendlyError(err) {
    if (!err) return 'Unknown error';
    if (err.name === 'NotReadableError') {
        return 'Cannot read file (moved, modified on disk, locked, or a folder).';
    }
    if (err.name === 'QuotaExceededError') {
        return 'Not enough disk space or browser memory to save output.';
    }
    if (err.name === 'RangeError') {
        return 'File exceeds in-memory buffer limit; use Chrome/Edge disk streaming.';
    }
    if (err.name === 'SecurityError') {
        return 'Browser blocked file access or Web Crypto.';
    }
    return err.message || String(err);
}

function formatBytes(n) {
    if (n === 0) return '0 B';
    if (n == null || n < 0) return '-';
    const units = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    let v = n;
    while (v >= 1024 && i < units.length - 1) {
        v /= 1024;
        i++;
    }
    return `${v >= 10 || i === 0 ? v.toFixed(i === 0 ? 0 : 1) : v.toFixed(2)} ${units[i]}`;
}

function formatSpeed(bytes, ms) {
    if (!ms || ms <= 0 || !bytes) return '';
    const mbps = (bytes / (1024 * 1024)) / (ms / 1000);
    return `${mbps >= 100 ? mbps.toFixed(0) : mbps.toFixed(1)} MB/s`;
}

function filterDroppedFiles(dataTransfer) {
    const items = Array.from(dataTransfer?.items || []);
    let skippedDirs = 0;
    const files = [];

    if (items.length > 0) {
        for (const item of items) {
            if (item.kind !== 'file') continue;
            const entry = item.webkitGetAsEntry?.();
            if (entry?.isDirectory) {
                skippedDirs++;
                continue;
            }
            const f = item.getAsFile();
            if (f) files.push(f);
        }
    } else {
        files.push(...Array.from(dataTransfer?.files || []));
    }

    if (skippedDirs > 0) {
        showToast("Folders aren't supported - drop files directly.");
    }
    return files;
}

function deriveHiddenName(carrierNameStr) {
    const safe = sanitizeFileName(carrierNameStr || 'carrier.png');
    const dot = safe.lastIndexOf('.');
    const stem = dot > 0 ? safe.slice(0, dot) : safe;
    return safe.toLowerCase().endsWith('.png') ? `${stem}.hidden.png` : `${stem}.png`;
}

themeToggle.addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme') || 'dark';
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('f2p-theme', next); } catch {}
});

function syncSlider(groupEl, animate = true) {
    if (!groupEl) return;
    const indicator = groupEl.querySelector('.seg-indicator');
    const active = groupEl.querySelector('.tab.active, .seg-btn.active');
    if (!indicator || !active || active.offsetWidth === 0) return;

    if (!animate) indicator.classList.add('no-anim');
    indicator.style.width = `${active.offsetWidth}px`;
    indicator.style.transform = `translateX(${active.offsetLeft}px)`;
    if (!animate) {
        void indicator.offsetWidth;
        indicator.classList.remove('no-anim');
    }
}

function syncAllSliders(animate = false, excludeGroup = null) {
    document.querySelectorAll('.tabs, .seg').forEach((g) => {
        if (g !== excludeGroup) syncSlider(g, animate);
    });
}

function syncOptionVisibility(excludeGroup = null) {
    compressionOption.hidden = state.tab === 'extract';
    hideOnlyOptions.hidden = state.tab !== 'hide';
    lsbDepthOption.hidden = state.tab !== 'hide' || state.hideMethod !== 'stego';
    optPassword.placeholder = state.tab === 'extract' ? 'Password' : 'Optional';
    requestAnimationFrame(() => syncAllSliders(false, excludeGroup));
}

tabs.forEach((btn) => {
    btn.addEventListener('click', () => {
        state.tab = btn.dataset.tab;
        tabs.forEach((t) => {
            const active = t === btn;
            t.classList.toggle('active', active);
            t.setAttribute('aria-selected', String(active));
        });
        const tabGroup = btn.closest('.tabs');
        syncSlider(tabGroup, true);
        for (const [k, el] of Object.entries(panels)) {
            el.hidden = k !== state.tab;
        }
        syncOptionVisibility(tabGroup);
    });
});
syncOptionVisibility();
syncAllSliders(false);
document.fonts?.ready?.then(() => syncAllSliders(false));
window.addEventListener('resize', () => syncAllSliders(false));

document.querySelectorAll('[data-compress]').forEach((btn) => {
    btn.addEventListener('click', () => {
        state.compression = btn.dataset.compress;
        document.querySelectorAll('[data-compress]').forEach((b) => b.classList.toggle('active', b === btn));
        syncSlider(btn.closest('.seg'), true);
    });
});

document.querySelectorAll('[data-method]').forEach((btn) => {
    btn.addEventListener('click', () => {
        state.hideMethod = btn.dataset.method;
        document.querySelectorAll('[data-method]').forEach((b) => b.classList.toggle('active', b === btn));
        const group = btn.closest('.seg');
        syncSlider(group, true);
        syncOptionVisibility(group);
        updateHideCapacity();
    });
});

document.querySelectorAll('[data-bpc]').forEach((btn) => {
    btn.addEventListener('click', () => {
        state.bpc = Number(btn.dataset.bpc);
        document.querySelectorAll('[data-bpc]').forEach((b) => b.classList.toggle('active', b === btn));
        syncSlider(btn.closest('.seg'), true);
        updateHideCapacity();
    });
});

optPassword.addEventListener('input', () => {
    state.password = optPassword.value;
    updateHideCapacity();
});

pwToggle.addEventListener('click', () => {
    const isPw = optPassword.type === 'password';
    optPassword.type = isPw ? 'text' : 'password';
    pwToggle.textContent = isPw ? 'Hide' : 'Show';
});

async function saveBlob(blob, fileName) {
    if ('showSaveFilePicker' in window) {
        try {
            const handle = await window.showSaveFilePicker({ suggestedName: fileName });
            const w = await handle.createWritable();
            await w.write(blob);
            await w.close();
            return;
        } catch (err) {
            if (err?.name === 'AbortError') return;
        }
    }
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function saveAllJobs(jobList) {
    const done = jobList.filter((j) => j.status === 'done' && j.outputBlob);
    if (done.length === 0) return;

    if ('showDirectoryPicker' in window && done.length > 1) {
        try {
            const dir = await window.showDirectoryPicker({ mode: 'readwrite' });
            for (const j of done) {
                const fh = await dir.getFileHandle(j.outputName, { create: true });
                const w = await fh.createWritable();
                await w.write(j.outputBlob);
                await w.close();
            }
            showToast(`Saved ${done.length} files`);
            return;
        } catch (err) {
            if (err?.name === 'AbortError') return;
        }
    }

    for (const j of done) {
        const url = URL.createObjectURL(j.outputBlob);
        const a = document.createElement('a');
        a.href = url;
        a.download = j.outputName;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
        await new Promise((r) => setTimeout(r, 150));
    }
    showToast(`Downloaded ${done.length} file(s)`);
}

function spawnWorker() {
    return new Worker(new URL('../worker.js', import.meta.url), { type: 'module' });
}

function createDiskBridge(worker, jobId, diskConfig) {
    let writable = null;
    let writeChain = Promise.resolve();

    const abortDisk = async () => {
        try {
            await writeChain;
        } catch {}
        if (writable) {
            await writable.abort().catch(() => {});
            writable = null;
        }
    };

    const handleMessage = (msg) => {
        if (msg.type === 'open-disk-sink') {
            writeChain = writeChain
                .then(async () => {
                    const fh = await diskConfig.dirHandle.getFileHandle(msg.fileName, { create: true });
                    writable = await fh.createWritable();
                    worker.postMessage({ type: 'sink-ready', id: jobId });
                })
                .catch((err) => {
                    worker.postMessage({ type: 'sink-ready', id: jobId, error: friendlyError(err) });
                });
            return true;
        }

        if (msg.type === 'write-chunk') {
            writeChain = writeChain
                .then(async () => {
                    if (!writable) {
                        if (diskConfig.singleHandle) {
                            writable = await diskConfig.singleHandle.createWritable();
                        } else {
                            const fh = await diskConfig.dirHandle.getFileHandle(diskConfig.targetName, { create: true });
                            writable = await fh.createWritable();
                        }
                    }
                    await writable.write(new Uint8Array(msg.buffer));
                    worker.postMessage({ type: 'write-ack', id: jobId, seq: msg.seq });
                })
                .catch((err) => {
                    worker.postMessage({ type: 'write-ack', id: jobId, seq: msg.seq, error: friendlyError(err) });
                });
            return true;
        }

        if (msg.type === 'close-disk-sink') {
            writeChain = writeChain
                .then(async () => {
                    if (writable) {
                        await writable.close();
                        writable = null;
                    }
                    worker.postMessage({ type: 'close-ack', id: jobId });
                })
                .catch((err) => {
                    worker.postMessage({ type: 'close-ack', id: jobId, error: friendlyError(err) });
                });
            return true;
        }

        if (msg.type === 'abort-disk-sink') {
            abortDisk();
            return true;
        }

        return false;
    };

    return { handleMessage, abortDisk };
}

function runWorkerTask(job, payload, diskConfig = null) {
    return new Promise((resolve) => {
        const worker = spawnWorker();
        activeWorkers.set(job.id, worker);
        const started = performance.now();
        const bridge = diskConfig ? createDiskBridge(worker, job.id, diskConfig) : null;
        if (bridge) activeCleanups.set(job.id, bridge.abortDisk);

        job.status = 'running';
        job.percent = Math.max(job.percent || 0, 2);
        job.statusText = 'Starting...';
        job.errorCode = null;

        const finish = () => {
            activeWorkers.delete(job.id);
            activeCleanups.delete(job.id);
            worker.terminate();
            resolve();
        };

        worker.onmessage = (e) => {
            const msg = e.data;
            if (!msg || msg.id !== job.id) return;
            if (bridge && bridge.handleMessage(msg)) return;

            if (msg.type === 'progress') {
                job.percent = msg.percent;
                job.statusText = msg.status;
                updateRowProgress(job);
            } else if (msg.type === 'done') {
                job.durationMs = performance.now() - started;
                job.status = 'done';
                job.percent = 100;
                job.diskSaved = Boolean(msg.diskSaved);
                const res = msg.result;
                if (msg.blob) {
                    job.outputBlob = msg.blob;
                    if (job.previewUrl) URL.revokeObjectURL(job.previewUrl);
                    job.previewUrl = res.pngBytes || msg.blob.type === 'image/png'
                        ? (msg.blob.size < PREVIEW_BLOB_LIMIT ? URL.createObjectURL(msg.blob) : null)
                        : null;
                } else {
                    job.outputBlob = null;
                }
                job.outputName = res.fileName;
                job.meta = res;
                job.statusText = msg.diskSaved
                    ? `Saved to disk (${(job.durationMs / 1000).toFixed(2)}s)`
                    : `${(job.durationMs / 1000).toFixed(2)}s`;
                finish();
            } else if (msg.type === 'error') {
                job.durationMs = performance.now() - started;
                job.status = 'error';
                job.errorCode = msg.code || null;
                job.statusText = msg.message || 'Failed';
                bridge?.abortDisk();
                finish();
            }
        };

        worker.onerror = (err) => {
            job.status = 'error';
            job.statusText = err?.message || 'Worker error';
            bridge?.abortDisk();
            finish();
        };

        worker.postMessage(payload);
    });
}

function createJob(file, kind) {
    const isSmallPng =
        (file.size ?? 0) < PREVIEW_BLOB_LIMIT &&
        (file.name.toLowerCase().endsWith('.png') || file.type === 'image/png');
    return {
        id: state.nextId++,
        kind,
        file,
        status: 'pending',
        percent: 0,
        statusText: 'Ready',
        errorCode: null,
        outputBlob: null,
        outputName: null,
        diskSaved: false,
        meta: null,
        durationMs: 0,
        previewUrl: isSmallPng ? URL.createObjectURL(file) : null,
        requiresPassword: false,
        inlinePassword: '',
    };
}

async function probeAddedExtractJobs(jobs) {
    const results = await Promise.all(
        jobs.map(async (job) => ({ job, info: await probePngEncryption(job.file) }))
    );

    let lockedCount = 0;
    for (const { job, info } of results) {
        if (!state.extractJobs.includes(job) || job.status !== 'pending') continue;
        if (info?.encrypted) {
            job.requiresPassword = true;
            job.statusText = 'Password required';
            lockedCount++;
        }
    }

    if (lockedCount > 0) {
        renderQueue('extract');
        showToast(lockedCount === 1 ? 'Password required' : `${lockedCount} files require a password`);
    }
}

function addJobs(kind, fileList) {
    const list = kind === 'convert' ? state.convertJobs : state.extractJobs;
    const added = [];
    for (const file of Array.from(fileList || [])) {
        const dup = list.some(
            (j) => j.file.name === file.name && j.file.size === file.size && j.status === 'pending'
        );
        if (!dup) {
            const job = createJob(file, kind);
            list.push(job);
            added.push(job);
        }
    }
    renderQueue(kind);
    if (kind === 'extract' && added.length > 0) {
        probeAddedExtractJobs(added);
    }
}

function clearJobs(kind) {
    const list = kind === 'convert' ? state.convertJobs : state.extractJobs;
    for (const j of list) {
        if (j.previewUrl) URL.revokeObjectURL(j.previewUrl);
    }
    list.length = 0;
    renderQueue(kind);
    updateBatchProgress(kind);
}

async function pickQueueDiskTarget(kind, queue) {
    const hasHuge = queue.some((j) => (j.file.size ?? 0) >= STREAM_DISK_THRESHOLD);
    if (!hasHuge) return null;

    if (kind === 'convert') {
        if (queue.length === 1 && 'showSaveFilePicker' in window) {
            const singleHandle = await window.showSaveFilePicker({
                suggestedName: `${sanitizeFileName(queue[0].file.name)}.png`,
            });
            return { singleHandle, dirHandle: null };
        }
        if ('showDirectoryPicker' in window) {
            const dirHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
            return { singleHandle: null, dirHandle };
        }
        return null;
    }

    if ('showDirectoryPicker' in window) {
        const dirHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
        return { singleHandle: null, dirHandle };
    }
    return null;
}

async function processQueue(kind, singleJob = null) {
    const isConv = kind === 'convert';
    if (isConv ? state.convertBusy : state.extractBusy) return;

    const list = isConv ? state.convertJobs : state.extractJobs;
    const queue = singleJob
        ? [singleJob]
        : list.filter((j) => j.status === 'pending' || j.status === 'error' || j.status === 'cancelled');
    if (queue.length === 0) return;

    if (!isConv && queue.every((j) => j.requiresPassword && !j.inlinePassword && !state.password)) {
        showToast('Enter password first');
        const targetJob = queue.find((j) => j.requiresPassword);
        const input = targetJob
            ? extractList.querySelector(`[data-job-id="${targetJob.id}"] .inline-unlock input`)
            : null;
        (input || optPassword).focus();
        return;
    }

    let diskTarget = null;
    try {
        diskTarget = await pickQueueDiskTarget(kind, queue);
    } catch (err) {
        if (err?.name === 'AbortError') return;
        showToast(friendlyError(err));
        return;
    }

    if (isConv) { state.convertBusy = true; state.convertCancel = false; state.convertBatch = queue; }
    else { state.extractBusy = true; state.extractCancel = false; state.extractBatch = queue; }
    renderQueue(kind);
    updateBatchProgress(kind);

    const sinkMode = diskTarget ? 'disk' : 'blob';
    let cursor = 0;
    const workerCount = Math.min(MAX_WORKERS, queue.length);

    const workers = Array.from({ length: workerCount }, async () => {
        while (!(isConv ? state.convertCancel : state.extractCancel)) {
            const job = queue[cursor++];
            if (!job) break;

            job.status = 'running';
            job.percent = 2;
            job.statusText = 'Starting...';
            job.errorCode = null;
            renderQueue(kind);
            updateBatchProgress(kind);

            const payload = isConv
                ? {
                      type: 'convert',
                      id: job.id,
                      file: job.file,
                      compression: state.compression,
                      password: state.password,
                      sinkMode,
                  }
                : {
                      type: 'extract',
                      id: job.id,
                      file: job.file,
                      password: job.inlinePassword || state.password,
                      sinkMode,
                  };

            const jobDisk = diskTarget
                ? {
                      singleHandle: diskTarget.singleHandle,
                      dirHandle: diskTarget.dirHandle,
                      targetName: isConv ? `${sanitizeFileName(job.file.name)}.png` : null,
                  }
                : null;

            await runWorkerTask(job, payload, jobDisk);
            renderQueue(kind);
            updateBatchProgress(kind);
        }
    });

    await Promise.all(workers);
    if (isConv) { state.convertBusy = false; state.convertCancel = false; state.convertBatch = []; }
    else { state.extractBusy = false; state.extractCancel = false; state.extractBatch = []; }
    renderQueue(kind);
    updateBatchProgress(kind);
}

function updateBatchProgress(kind) {
    const isConv = kind === 'convert';
    const busy = isConv ? state.convertBusy : state.extractBusy;
    const list = isConv ? state.convertJobs : state.extractJobs;
    const batch = isConv ? state.convertBatch : state.extractBatch;
    const box = isConv ? convertBatchBox : extractBatchBox;
    const labelEl = isConv ? convertBatchLabel : extractBatchLabel;
    const pctEl = isConv ? convertBatchPct : extractBatchPct;
    const fillEl = isConv ? convertBatchFill : extractBatchFill;

    if (!busy || batch.length === 0) {
        const failed = list.filter((j) => j.status === 'error');
        if (failed.length > 0) {
            box.hidden = false;
            box.classList.add('is-error');
            labelEl.textContent = `${failed.length} failed - see error below`;
            pctEl.textContent = 'Error';
            fillEl.className = 'fill error';
            fillEl.style.width = '100%';
        } else {
            box.hidden = true;
            box.classList.remove('is-error');
        }
        return;
    }

    box.hidden = false;
    box.classList.remove('is-error');
    const finished = batch.filter((j) => j.status === 'done' || j.status === 'error' || j.status === 'cancelled').length;
    const totalPct = batch.reduce((acc, j) => acc + (j.status === 'done' ? 100 : (j.percent || 0)), 0);
    const avgPct = Math.min(100, Math.round(totalPct / batch.length));

    labelEl.textContent = `${finished} / ${batch.length} file${batch.length === 1 ? '' : 's'}`;
    pctEl.textContent = `${avgPct}%`;
    fillEl.className = 'fill running';
    fillEl.style.width = `${avgPct}%`;
}

function cancelQueue(kind) {
    const isConv = kind === 'convert';
    const list = isConv ? state.convertJobs : state.extractJobs;
    if (isConv) state.convertCancel = true;
    else state.extractCancel = true;

    for (const job of list) {
        if (job.status === 'running') {
            const w = activeWorkers.get(job.id);
            if (w) {
                w.terminate();
                activeWorkers.delete(job.id);
            }
            const abortFn = activeCleanups.get(job.id);
            if (abortFn) {
                abortFn();
                activeCleanups.delete(job.id);
            }
            job.status = 'cancelled';
            job.statusText = 'Cancelled';
        }
    }
    if (isConv) { state.convertBusy = false; state.convertBatch = []; }
    else { state.extractBusy = false; state.extractBatch = []; }
    renderQueue(kind);
    updateBatchProgress(kind);
    showToast('Cancelled');
}

function updateRowProgress(job) {
    const listEl = job.kind === 'convert' ? convertList : extractList;
    const row = listEl.querySelector(`[data-job-id="${job.id}"]`);
    if (row) {
        const fill = row.querySelector('.fill');
        const st = row.querySelector('.job-status');
        if (fill) {
            fill.style.width = `${job.percent}%`;
            fill.className = `fill ${job.status}`;
        }
        if (st) st.textContent = `${job.statusText} (${job.percent}%)`;
    }
    updateBatchProgress(job.kind);
}

function renderQueue(kind) {
    const isConv = kind === 'convert';
    const list = isConv ? state.convertJobs : state.extractJobs;
    const busy = isConv ? state.convertBusy : state.extractBusy;

    const boxEl = isConv ? convertQueueBox : extractQueueBox;
    const countEl = isConv ? convertCount : extractCount;
    const listEl = isConv ? convertList : extractList;
    const summaryEl = isConv ? convertSummary : extractSummary;
    const runBtn = isConv ? convertRun : extractRun;
    const cancelBtn = isConv ? convertCancel : extractCancel;
    const saveAllBtn = isConv ? convertSaveAll : extractSaveAll;
    const clearBtn = isConv ? convertClear : extractClear;

    const hasJobs = list.length > 0;
    boxEl.hidden = !hasJobs;
    countEl.textContent = `${list.length} file${list.length === 1 ? '' : 's'}`;

    const hasRunnable = list.some((j) => j.status === 'pending' || j.status === 'error' || j.status === 'cancelled');
    const hasSaveable = list.some((j) => j.status === 'done' && j.outputBlob);

    runBtn.hidden = busy;
    runBtn.disabled = !hasRunnable || busy;
    cancelBtn.hidden = !busy;
    saveAllBtn.disabled = !hasSaveable;
    clearBtn.disabled = busy || !hasJobs;

    listEl.innerHTML = '';
    for (const job of list) {
        const li = document.createElement('li');
        li.className = 'queue-item';
        li.dataset.jobId = String(job.id);

        const thumb = document.createElement('button');
        thumb.type = 'button';
        thumb.className = `thumb-btn${job.previewUrl ? ' clickable' : ''}`;
        if (job.previewUrl) {
            const img = document.createElement('img');
            img.src = job.previewUrl;
            img.alt = '';
            thumb.appendChild(img);
            thumb.addEventListener('click', () => openPreview({
                title: job.outputName || job.file.name,
                url: job.previewUrl,
                width: job.meta?.width,
                height: job.meta?.height,
                inSize: job.file.size,
                outSize: job.outputBlob?.size ?? job.meta?.outputSize,
                sha256: job.meta?.sha256,
                blob: job.outputBlob || job.file,
                saveName: job.outputName || job.file.name,
            }));
        } else {
            thumb.disabled = true;
            thumb.textContent = job.diskSaved ? 'DISK' : '·';
        }

        const main = document.createElement('div');
        main.className = 'item-main';

        const top = document.createElement('div');
        top.className = 'row-top';
        const nameSpan = document.createElement('span');
        nameSpan.className = 'item-name';
        nameSpan.textContent = job.outputName || job.file.name;
        top.appendChild(nameSpan);

        if (job.status === 'done' && job.meta) {
            if (isConv) {
                const encType = document.createElement('span');
                encType.className = 'badge';
                encType.textContent = job.meta.usedZlib ? 'Zlib' : 'Store';
                top.appendChild(encType);
                if (job.meta.encrypted) {
                    const eb = document.createElement('span');
                    eb.className = 'badge ok';
                    eb.textContent = 'AES-256';
                    top.appendChild(eb);
                }
            } else {
                const mb = document.createElement('span');
                mb.className = 'badge';
                mb.textContent = job.meta.mode === 'stego'
                    ? `Stego ${job.meta.bpc}bpc`
                    : job.meta.mode === 'chunk' ? 'Chunk' : 'Convert';
                top.appendChild(mb);
                const vb = document.createElement('span');
                vb.className = 'badge ok';
                vb.textContent = job.meta.encrypted ? 'AES-256 ✓' : 'SHA-256 ✓';
                top.appendChild(vb);
            }
        } else if (
            !isConv &&
            ((job.requiresPassword && job.status === 'pending') ||
                job.errorCode === 'PASSWORD_REQUIRED' ||
                job.errorCode === 'WRONG_PASSWORD')
        ) {
            const lb = document.createElement('span');
            lb.className = 'badge warn';
            lb.textContent = job.errorCode === 'WRONG_PASSWORD' ? 'Wrong password' : 'Password required';
            top.appendChild(lb);
        }

        const sub = document.createElement('div');
        sub.className = 'item-sub mono';
        const sizeEl = document.createElement('span');
        const outBytes = job.outputBlob?.size ?? job.meta?.outputSize;
        if (job.status === 'done' && outBytes != null) {
            const ratio = job.file.size > 0
                ? ` (${Math.round((outBytes / job.file.size) * 100)}%)`
                : '';
            const speed = formatSpeed(Math.max(job.file.size, outBytes), job.durationMs);
            sizeEl.textContent = `${formatBytes(job.file.size)} → ${formatBytes(outBytes)}${ratio}${speed ? ' · ' + speed : ''}`;
        } else {
            sizeEl.textContent = formatBytes(job.file.size);
        }

        const stEl = document.createElement('span');
        stEl.className = `job-status${job.status === 'error' ? ' badge err' : ''}`;
        if (job.status === 'running') {
            stEl.textContent = `${job.statusText} (${job.percent}%)`;
        } else if (job.status === 'error') {
            stEl.textContent = (job.errorCode === 'PASSWORD_REQUIRED' || job.errorCode === 'WRONG_PASSWORD') ? 'Locked' : 'Failed';
        } else {
            stEl.textContent = job.statusText;
        }
        sub.append(sizeEl, stEl);

        const track = document.createElement('div');
        track.className = 'track';
        const fill = document.createElement('div');
        fill.className = `fill ${job.status}`;
        fill.style.width = `${job.status === 'error' ? 100 : job.percent}%`;
        track.appendChild(fill);

        main.append(top, sub, track);

        if (job.status === 'error' && job.statusText) {
            const errEl = document.createElement('div');
            errEl.className = 'job-error mono';
            errEl.textContent = job.statusText;
            main.appendChild(errEl);
        }

        const actions = document.createElement('div');
        actions.className = 'item-actions';

        if (job.status === 'done' && job.outputBlob) {
            const sb = document.createElement('button');
            sb.type = 'button';
            sb.className = 'btn btn-secondary btn-xs';
            sb.textContent = 'Save';
            sb.addEventListener('click', () => saveBlob(job.outputBlob, job.outputName));
            actions.appendChild(sb);
        } else if (job.status === 'error' || job.status === 'cancelled') {
            const rb = document.createElement('button');
            rb.type = 'button';
            rb.className = 'btn btn-secondary btn-xs';
            rb.textContent = 'Retry';
            rb.disabled = busy;
            rb.addEventListener('click', () => processQueue(kind, job));
            actions.appendChild(rb);
        }

        if (job.status !== 'running') {
            const xb = document.createElement('button');
            xb.type = 'button';
            xb.className = 'btn btn-ghost btn-xs';
            xb.textContent = '×';
            xb.title = 'Remove';
            xb.addEventListener('click', () => {
                if (job.previewUrl) URL.revokeObjectURL(job.previewUrl);
                const idx = list.indexOf(job);
                if (idx >= 0) list.splice(idx, 1);
                renderQueue(kind);
                updateBatchProgress(kind);
            });
            actions.appendChild(xb);
        }

        li.append(thumb, main, actions);

        if (
            !isConv &&
            ((job.requiresPassword && job.status === 'pending') ||
                job.errorCode === 'PASSWORD_REQUIRED' ||
                job.errorCode === 'WRONG_PASSWORD')
        ) {
            const unlockRow = document.createElement('div');
            unlockRow.className = 'inline-unlock';
            const pwInput = document.createElement('input');
            pwInput.type = 'password';
            pwInput.className = 'input';
            pwInput.placeholder = job.errorCode === 'WRONG_PASSWORD' ? 'Wrong password - try again' : 'Enter password';
            pwInput.value = job.inlinePassword;
            pwInput.addEventListener('input', () => { job.inlinePassword = pwInput.value; });
            pwInput.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && !busy) processQueue('extract', job);
            });
            const unlockBtn = document.createElement('button');
            unlockBtn.type = 'button';
            unlockBtn.className = 'btn btn-primary btn-xs';
            unlockBtn.textContent = 'Unlock';
            unlockBtn.disabled = busy;
            unlockBtn.addEventListener('click', () => processQueue('extract', job));
            unlockRow.append(pwInput, unlockBtn);
            li.appendChild(unlockRow);
        }

        listEl.appendChild(li);
    }

    const done = list.filter((j) => j.status === 'done');
    if (done.length > 0) {
        const totalIn = done.reduce((a, j) => a + j.file.size, 0);
        const totalOut = done.reduce((a, j) => a + (j.outputBlob?.size ?? j.meta?.outputSize ?? 0), 0);
        const totalSec = (done.reduce((a, j) => a + j.durationMs, 0) / 1000).toFixed(2);
        summaryEl.hidden = false;
        summaryEl.textContent = `${done.length} done · ${formatBytes(totalIn)} → ${formatBytes(totalOut)} · ${totalSec}s`;
    } else {
        summaryEl.hidden = true;
    }
}

function wireDrop(dropEl, inputEl, onFiles) {
    dropEl.addEventListener('click', () => inputEl.click());
    dropEl.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            inputEl.click();
        }
    });
    inputEl.addEventListener('change', () => {
        if (inputEl.files?.length) onFiles(inputEl.files);
        inputEl.value = '';
    });
    dropEl.addEventListener('dragover', (e) => { e.preventDefault(); dropEl.classList.add('dragover'); });
    dropEl.addEventListener('dragleave', () => dropEl.classList.remove('dragover'));
    dropEl.addEventListener('drop', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropEl.classList.remove('dragover');
        dragCounter = 0;
        dragOverlay.classList.remove('visible');
        const files = filterDroppedFiles(e.dataTransfer);
        if (files.length > 0) onFiles(files);
    });
}

wireDrop(convertDrop, convertInput, (files) => addJobs('convert', files));
wireDrop(extractDrop, extractInput, (files) => addJobs('extract', files));

convertRun.addEventListener('click', () => processQueue('convert'));
convertCancel.addEventListener('click', () => cancelQueue('convert'));
convertSaveAll.addEventListener('click', () => saveAllJobs(state.convertJobs));
convertClear.addEventListener('click', () => clearJobs('convert'));

extractRun.addEventListener('click', () => processQueue('extract'));
extractCancel.addEventListener('click', () => cancelQueue('extract'));
extractSaveAll.addEventListener('click', () => saveAllJobs(state.extractJobs));
extractClear.addEventListener('click', () => clearJobs('extract'));

async function readPngHeaderDims(file) {
    const head = new Uint8Array(await file.slice(0, 24).arrayBuffer());
    if (head.length < 24) return null;
    const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    for (let i = 0; i < 8; i++) {
        if (head[i] !== sig[i]) return null;
    }
    if (head[12] !== 0x49 || head[13] !== 0x48 || head[14] !== 0x44 || head[15] !== 0x52) {
        return null;
    }
    const view = new DataView(head.buffer, head.byteOffset, head.byteLength);
    return { width: view.getUint32(16, false), height: view.getUint32(20, false) };
}

async function setCarrierFile(file) {
    if (!file) return;
    if (state.carrier?.url) URL.revokeObjectURL(state.carrier.url);

    const url = URL.createObjectURL(file);
    const carrierEntry = { file, url, width: 0, height: 0 };
    state.carrier = carrierEntry;

    carrierThumb.onload = null;
    carrierThumb.onerror = null;
    carrierThumb.src = url;
    carrierName.textContent = file.name;
    carrierDims.textContent = formatBytes(file.size);
    carrierEmpty.hidden = true;
    carrierFilled.hidden = false;
    carrierClear.hidden = false;
    hideProgressBox.hidden = true;
    hideProgressBox.classList.remove('is-error');

    try {
        const pngDims = await readPngHeaderDims(file);
        if (state.carrier !== carrierEntry) return;

        if (pngDims && pngDims.width > 0 && pngDims.height > 0) {
            carrierEntry.width = pngDims.width;
            carrierEntry.height = pngDims.height;
            carrierDims.textContent = `${pngDims.width}×${pngDims.height} px · ${formatBytes(file.size)}`;
            updateHideCapacity();
            return;
        }
    } catch (err) {
        if (state.carrier !== carrierEntry) return;
        const msg = friendlyError(err);
        carrierDims.textContent = msg;
        showToast(msg);
        return;
    }

    carrierThumb.onload = () => {
        if (state.carrier !== carrierEntry) return;
        carrierEntry.width = carrierThumb.naturalWidth || 0;
        carrierEntry.height = carrierThumb.naturalHeight || 0;
        if (carrierEntry.width && carrierEntry.height) {
            carrierDims.textContent = `${carrierEntry.width}×${carrierEntry.height} px · ${formatBytes(file.size)}`;
            updateHideCapacity();
        }
    };
    carrierThumb.onerror = () => {
        if (state.carrier !== carrierEntry) return;
        carrierDims.textContent = 'Unsupported or invalid image';
        showToast('Unsupported or invalid image');
    };
    if (carrierThumb.complete && carrierThumb.naturalWidth > 0) {
        carrierThumb.onload();
    }
    updateHideCapacity();
}

function clearCarrier() {
    if (state.carrier?.url) URL.revokeObjectURL(state.carrier.url);
    state.carrier = null;
    carrierEmpty.hidden = false;
    carrierFilled.hidden = true;
    carrierClear.hidden = true;
    hideProgressBox.hidden = true;
    hideProgressBox.classList.remove('is-error');
    updateHideCapacity();
}

function setSecretFile(file) {
    if (!file) return;
    state.secret = { file };
    secretName.textContent = file.name;
    secretSize.textContent = formatBytes(file.size);
    secretEmpty.hidden = true;
    secretFilled.hidden = false;
    secretClear.hidden = false;
    hideProgressBox.hidden = true;
    hideProgressBox.classList.remove('is-error');
    updateHideCapacity();
}

function clearSecret() {
    state.secret = null;
    secretEmpty.hidden = false;
    secretFilled.hidden = true;
    secretClear.hidden = true;
    hideProgressBox.hidden = true;
    hideProgressBox.classList.remove('is-error');
    updateHideCapacity();
}

function updateHideCapacity() {
    const ready = Boolean(state.carrier && state.secret);
    hideRun.disabled = !ready || state.hideBusy;

    if (!state.carrier || !state.carrier.width) {
        capacityBox.hidden = true;
        return;
    }

    capacityBox.hidden = false;
    const encOverhead = state.password ? 44 : 0;
    const estPayload = state.secret ? state.secret.file.size + 64 + encOverhead : 0;

    if (state.hideMethod === 'chunk') {
        capacityLabel.textContent = state.secret
            ? `Payload ~${formatBytes(estPayload)} · Chunk mode (unlimited)`
            : 'Chunk mode (unlimited capacity)';
        capacityBadge.className = 'badge ok';
        capacityBadge.textContent = 'Chunk (fpDa)';
        capacityFill.style.width = '100%';
        capacityFill.className = 'fill done';
        return;
    }

    if (state.hideMethod === 'auto') {
        const max4 = maxStegoCapacity(state.carrier.width, state.carrier.height, 4);
        if (!state.secret) {
            capacityLabel.textContent = `Max Stego LSB capacity: ${formatBytes(max4)}`;
            capacityBadge.className = 'badge';
            capacityBadge.textContent = 'Auto (1–4 bpc / Chunk)';
            capacityFill.style.width = '0%';
            capacityFill.className = 'fill';
            return;
        }

        const bestBpc = chooseBestBpc(state.carrier.width, state.carrier.height, estPayload);
        if (bestBpc !== null) {
            const cap = maxStegoCapacity(state.carrier.width, state.carrier.height, bestBpc);
            const pct = cap > 0 ? Math.min(100, Math.round((estPayload / cap) * 100)) : 100;
            capacityLabel.textContent = `~${formatBytes(estPayload)} / ${formatBytes(cap)} (${pct}%)`;
            capacityBadge.className = 'badge ok';
            capacityBadge.textContent = `Auto → Stego ${bestBpc} bpc`;
            capacityFill.style.width = `${pct}%`;
            capacityFill.className = 'fill done';
        } else {
            capacityLabel.textContent = `~${formatBytes(estPayload)} exceeds ${formatBytes(max4)} max LSB`;
            capacityBadge.className = 'badge warn';
            capacityBadge.textContent = 'Auto → Chunk';
            capacityFill.style.width = '100%';
            capacityFill.className = 'fill';
        }
        return;
    }

    const cap = maxStegoCapacity(state.carrier.width, state.carrier.height, state.bpc);
    const pct = cap > 0 ? Math.min(100, Math.round((estPayload / cap) * 100)) : 100;
    capacityFill.style.width = `${state.secret ? pct : 0}%`;

    if (!state.secret) {
        capacityLabel.textContent = `Stego ${state.bpc} bpc capacity: ${formatBytes(cap)}`;
        capacityBadge.className = 'badge';
        capacityBadge.textContent = `Stego ${state.bpc} bpc`;
        capacityFill.className = 'fill';
        return;
    }

    if (estPayload <= cap) {
        capacityLabel.textContent = `~${formatBytes(estPayload)} / ${formatBytes(cap)} (${pct}%)`;
        capacityBadge.className = 'badge ok';
        capacityBadge.textContent = `Fits Stego ${state.bpc} bpc`;
        capacityFill.className = 'fill done';
    } else {
        capacityLabel.textContent = `~${formatBytes(estPayload)} exceeds ${formatBytes(cap)} LSB`;
        capacityBadge.className = 'badge err';
        capacityBadge.textContent = 'Over capacity';
        capacityFill.className = 'fill error';
    }
}

carrierClear.addEventListener('click', (e) => { e.stopPropagation(); clearCarrier(); });
secretClear.addEventListener('click', (e) => { e.stopPropagation(); clearSecret(); });
wireDrop(carrierDrop, carrierInput, (files) => setCarrierFile(files[0]));
wireDrop(secretDrop, secretInput, (files) => setSecretFile(files[0]));

hideCancel.addEventListener('click', () => {
    if (state.hideWorker) {
        state.hideWorker.terminate();
        state.hideWorker = null;
    }
    if (state.hideAbortDisk) {
        state.hideAbortDisk();
        state.hideAbortDisk = null;
    }
    state.hideBusy = false;
    hideRun.hidden = false;
    hideRun.disabled = !(state.carrier && state.secret);
    hideCancel.hidden = true;
    hideProgressBox.hidden = true;
    hideProgressBox.classList.remove('is-error');
    hideStatus.textContent = 'Cancelled';
    showToast('Cancelled');
});

hideRun.addEventListener('click', async () => {
    if (!state.carrier || !state.secret || state.hideBusy) return;

    let singleHandle = null;
    const totalEst = (state.carrier.file.size ?? 0) + (state.secret.file.size ?? 0);
    if (totalEst >= STREAM_DISK_THRESHOLD && 'showSaveFilePicker' in window) {
        try {
            singleHandle = await window.showSaveFilePicker({
                suggestedName: deriveHiddenName(state.carrier.file.name),
            });
        } catch (err) {
            if (err?.name === 'AbortError') return;
            showToast(friendlyError(err));
            return;
        }
    }

    state.hideBusy = true;
    hideRun.hidden = true;
    hideCancel.hidden = false;
    hideStatus.textContent = '';
    hideProgressBox.hidden = false;
    hideProgressBox.classList.remove('is-error');
    hideProgressLabel.textContent = 'Starting...';
    hideProgressPct.textContent = '2%';
    hideProgressFill.style.width = '2%';
    hideProgressFill.className = 'fill running';

    if (state.hideResult?.url) {
        URL.revokeObjectURL(state.hideResult.url);
        state.hideResult = null;
    }
    hideResultCard.hidden = true;

    const worker = spawnWorker();
    state.hideWorker = worker;
    const diskConfig = singleHandle ? { singleHandle, dirHandle: null } : null;
    const bridge = diskConfig ? createDiskBridge(worker, 1, diskConfig) : null;
    state.hideAbortDisk = bridge ? bridge.abortDisk : null;
    const started = performance.now();

    const finishHideUi = () => {
        state.hideBusy = false;
        state.hideWorker = null;
        state.hideAbortDisk = null;
        hideRun.hidden = false;
        hideRun.disabled = !(state.carrier && state.secret);
        hideCancel.hidden = true;
        worker.terminate();
    };

    const showHideError = (msg) => {
        hideProgressBox.hidden = false;
        hideProgressBox.classList.add('is-error');
        hideProgressFill.className = 'fill error';
        hideProgressFill.style.width = '100%';
        hideProgressPct.textContent = 'Error';
        hideProgressLabel.textContent = msg;
        bridge?.abortDisk();
        finishHideUi();
        showToast(msg);
    };

    worker.onmessage = (e) => {
        const msg = e.data;
        if (!msg) return;
        if (bridge && bridge.handleMessage(msg)) return;

        if (msg.type === 'progress') {
            hideProgressLabel.textContent = msg.status;
            hideProgressPct.textContent = `${msg.percent}%`;
            hideProgressFill.style.width = `${msg.percent}%`;
        } else if (msg.type === 'done') {
            const durationMs = performance.now() - started;
            const res = msg.result;
            const blob = msg.blob || null;
            const url = blob && blob.size < PREVIEW_BLOB_LIMIT ? URL.createObjectURL(blob) : null;
            state.hideResult = { blob, url, result: res, durationMs, diskSaved: Boolean(msg.diskSaved) };

            if (url) {
                hideResultThumb.src = url;
                hideResultThumb.hidden = false;
                hidePreviewBtn.disabled = false;
                hidePreviewBtn.classList.add('clickable');
            } else {
                hideResultThumb.removeAttribute('src');
                hideResultThumb.hidden = true;
                hidePreviewBtn.disabled = true;
                hidePreviewBtn.classList.remove('clickable');
            }
            hideResultName.textContent = res.fileName;
            hideResultMethod.className = 'badge ok';
            hideResultMethod.textContent = res.method === 'stego' ? `Stego ${res.bpc} bpc` : 'Chunk (fpDa)';
            hideResultEnc.hidden = !res.encrypted;
            const spd = formatSpeed(Math.max(res.inputSize, res.outputSize), durationMs);
            hideResultMeta.textContent = `${formatBytes(res.outputSize)} · ${(durationMs / 1000).toFixed(2)}s${spd ? ' · ' + spd : ''}${msg.diskSaved ? ' · Saved to disk' : ''}`;
            hideSave.hidden = Boolean(msg.diskSaved);
            hideResultCard.hidden = false;

            hideProgressBox.hidden = true;
            finishHideUi();
            showToast(msg.diskSaved ? 'Saved to disk' : 'Hidden in PNG');
        } else if (msg.type === 'error') {
            showHideError(msg.message || 'Failed');
        }
    };

    worker.onerror = (err) => {
        showHideError(err?.message || 'Worker error');
    };

    worker.postMessage({
        type: 'hide',
        id: 1,
        carrierFile: state.carrier.file,
        secretFile: state.secret.file,
        method: state.hideMethod,
        bpc: state.bpc,
        compression: state.compression,
        password: state.password,
        sinkMode: diskConfig ? 'disk' : 'blob',
    });
});

hideSave.addEventListener('click', () => {
    if (state.hideResult?.blob) saveBlob(state.hideResult.blob, state.hideResult.result.fileName);
});

hidePreviewBtn.addEventListener('click', () => {
    if (!state.hideResult?.url) return;
    const r = state.hideResult.result;
    openPreview({
        title: r.fileName,
        url: state.hideResult.url,
        width: r.width,
        height: r.height,
        inSize: r.inputSize,
        outSize: r.outputSize,
        sha256: r.sha256,
        blob: state.hideResult.blob,
        saveName: r.fileName,
    });
});

function openPreview(target) {
    state.previewTarget = target;
    previewTitle.textContent = target.title;
    previewImg.src = target.url;
    previewDims.textContent = target.width && target.height ? `${target.width} × ${target.height} px` : '-';
    previewSize.textContent = target.outSize != null
        ? `${formatBytes(target.inSize)} → ${formatBytes(target.outSize)}`
        : formatBytes(target.inSize);
    previewHash.textContent = target.sha256 || 'Run operation to compute';
    previewDialog.showModal();
}

previewClose.addEventListener('click', () => previewDialog.close());
previewDialog.addEventListener('click', (e) => {
    if (e.target === previewDialog) previewDialog.close();
});
previewSave.addEventListener('click', () => {
    if (state.previewTarget?.blob) saveBlob(state.previewTarget.blob, state.previewTarget.saveName);
});
previewCopy.addEventListener('click', async () => {
    const h = previewHash.textContent;
    if (!h || h === '-') return;
    try {
        await navigator.clipboard.writeText(h);
        showToast('Hash copied');
    } catch {
        showToast('Copy failed');
    }
});

let dragCounter = 0;
window.addEventListener('dragenter', (e) => {
    if (!e.dataTransfer?.types?.includes('Files')) return;
    dragCounter++;
    dragOverlay.classList.add('visible');
});
window.addEventListener('dragover', (e) => {
    if (e.dataTransfer?.types?.includes('Files')) e.preventDefault();
});
window.addEventListener('dragleave', (e) => {
    if (e.relatedTarget === null || --dragCounter <= 0) {
        dragCounter = 0;
        dragOverlay.classList.remove('visible');
    }
});
window.addEventListener('drop', (e) => {
    if (!e.dataTransfer?.types?.includes('Files')) return;
    e.preventDefault();
    dragCounter = 0;
    dragOverlay.classList.remove('visible');
    const files = filterDroppedFiles(e.dataTransfer);
    if (!files.length) return;

    if (state.tab === 'convert') addJobs('convert', files);
    else if (state.tab === 'extract') addJobs('extract', files);
    else if (state.tab === 'hide') {
        for (const f of files) {
            if (!state.carrier && f.type.startsWith('image/')) setCarrierFile(f);
            else setSecretFile(f);
        }
    }
});

window.addEventListener('paste', (e) => {
    const files = e.clipboardData?.files;
    if (!files?.length) return;
    if (state.tab === 'convert') addJobs('convert', files);
    else if (state.tab === 'extract') addJobs('extract', files);
    else if (state.tab === 'hide') {
        const f = files[0];
        if (!state.carrier && f.type.startsWith('image/')) setCarrierFile(f);
        else setSecretFile(f);
    }
    showToast(`Pasted ${files.length} file(s)`);
});
