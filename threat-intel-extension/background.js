console.log("Background service worker loaded");

// ---------------------------------------------------------------------------
// In-memory result cache
// ---------------------------------------------------------------------------
const resultCache = new Map();
const CACHE_TTL_MS = 10 * 60 * 1000;

function getCached(indicator, activeKeys = {}) {
    const entry = resultCache.get(indicator);
    if (!entry) return null;
    if (Date.now() > entry.expiresAt) { resultCache.delete(indicator); return null; }

    const res = entry.result;
    if (activeKeys.vtApiKey && res.vt === undefined) return null;
    if (activeKeys.otxKey && res.otx === undefined) return null;
    if (activeKeys.abuseKey && res.abuseipdb === undefined) return null;
    if (activeKeys.netDbKey && res.networksdb === undefined) return null;

    return res;
}

function setCache(indicator, result) {
    resultCache.set(indicator, { result, expiresAt: Date.now() + CACHE_TTL_MS });
}

// ---------------------------------------------------------------------------
// Background Service State
// ---------------------------------------------------------------------------

let bulkJob = {
    indicators: [],
    currentIndex: -1,
    results: [],
    isActive: false,
    isStarting: false,
    completedCount: 0,
    cachedKeys: null
};

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'checkReputation') {
        handleCheck(request.indicator).then(sendResponse);
        return true;
    }
    if (request.action === 'startBulk') {
        startBulkJob(request.indicators);
        sendResponse({ status: 'started' });
    }
    if (request.action === 'cancelBulk') {
        cancelBulkJob();
        sendResponse({ status: 'cancelled' });
    }
    if (request.action === 'getBulkStatus') {
        sendResponse({
            isActive: bulkJob.isActive,
            currentIndex: bulkJob.currentIndex,
            total: bulkJob.indicators.length
        });
    }
});

async function startBulkJob(indicators) {
    if (bulkJob.isActive || bulkJob.isStarting) return;
    bulkJob.isStarting = true;

    const keys = await chrome.storage.local.get(['vtApiKey', 'otxKey', 'abuseKey', 'netDbKey']);

    bulkJob = {
        indicators,
        currentIndex: 0,
        results: [],
        isActive: true,
        isStarting: false,
        completedCount: 0,
        cachedKeys: keys
    };

    await chrome.storage.local.set({
        bulkStatus: 'running',
        bulkResults: [],
        bulkTotal: indicators.length,
        bulkCurrent: 0,
        lastBulkResults: []
    });

    runBulkQueue();
}

function cancelBulkJob() {
    bulkJob.isActive = false;
    chrome.storage.local.set({ bulkStatus: 'idle' });
}

async function runBulkQueue() {
    const CONCURRENCY = 3;
    const BATCH_FLUSH = 5;
    const total = bulkJob.indicators.length;

    const worker = async () => {
        while (bulkJob.isActive) {
            const idx = bulkJob.currentIndex < total ? bulkJob.currentIndex++ : -1;
            if (idx < 0 || idx >= total) break;

            const indicator = bulkJob.indicators[idx];
            try {
                const result = await handleCheck(indicator, bulkJob.cachedKeys);
                if (bulkJob.isActive) {
                    bulkJob.results.push(result);
                    bulkJob.completedCount++;
                    const count = bulkJob.completedCount;

                    const shouldFlush = (count % BATCH_FLUSH === 0) || (count === total);

                    if (shouldFlush) {
                        await chrome.storage.local.set({
                            bulkResults: bulkJob.results,
                            lastBulkResults: bulkJob.results,
                            bulkCurrent: count,
                            lastBulkItem: result
                        });
                    } else {
                        await chrome.storage.local.set({
                            bulkCurrent: count,
                            lastBulkItem: result
                        });
                    }
                }
            } catch (err) {
                console.error("Analysis failed:", indicator, err);
                bulkJob.completedCount++;
                await chrome.storage.local.set({ bulkCurrent: bulkJob.completedCount });
            }

            if (bulkJob.isActive && bulkJob.currentIndex < total) {
                await new Promise(r => setTimeout(r, 150));
            }
        }
    };

    const workers = Array.from({ length: Math.min(CONCURRENCY, total) }, () => worker());
    await Promise.all(workers);

    if (bulkJob.isActive) {
        await chrome.storage.local.set({
            bulkResults: bulkJob.results,
            lastBulkResults: bulkJob.results,
            bulkStatus: 'completed'
        });
        bulkJob.isActive = false;
    }
}

chrome.runtime.onInstalled.addListener(() => {
    chrome.contextMenus.create({ id: "vt-quick-check", title: "Check '%s' with Threat Intel", contexts: ["selection"] });
});

chrome.contextMenus.onClicked.addListener((info) => {
    if (info.menuItemId === "vt-quick-check" && info.selectionText) {
        chrome.storage.local.set({ pendingIndicator: info.selectionText.trim() }, () => {
            chrome.action.openPopup();
        });
    }
});

async function handleCheck(indicator, keys = null) {
    indicator = indicator.trim().replace(/^https?:\/\//, '').replace(/\/$/, '');

    const { disabledSources = [] } = await chrome.storage.local.get('disabledSources');

    if (!keys) {
        keys = await chrome.storage.local.get(['vtApiKey', 'otxKey', 'abuseKey', 'netDbKey']);
    }

    const activeKeys = { ...keys };
    disabledSources.forEach(src => { activeKeys[src] = null; });
    keys = activeKeys;

    // Layer 1: Check in-memory result cache and strip disabled sources so history doesn't leak
    const cached = getCached(indicator, activeKeys);
    if (cached) {
        const resultClone = { ...cached };
        if (disabledSources.includes('vtApiKey')) delete resultClone.vt;
        if (disabledSources.includes('otxKey')) delete resultClone.otx;
        if (disabledSources.includes('abuseKey')) delete resultClone.abuseipdb;
        if (disabledSources.includes('netDbKey')) delete resultClone.networksdb;
        return resultClone;
    }

    const isIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(indicator);
    const isDomain = /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(indicator) && !isIP;
    const isURL = indicator.includes('://') || indicator.includes('/');
    const isHash = /^[a-fA-F0-9]{32,64}$/.test(indicator);

    if (!isIP && !isDomain && !isURL && !isHash) return { indicator, error: 'Unsupported type' };
    if (!keys.vtApiKey && !keys.otxKey && !keys.abuseKey && !keys.netDbKey) return { indicator, error: 'No API keys configured' };

    const promises = [];

    if (keys.vtApiKey) {
        let vtUrl = `https://www.virustotal.com/api/v3/files/${indicator}`;
        if (isIP) vtUrl = `https://www.virustotal.com/api/v3/ip_addresses/${indicator}`;
        else if (isDomain) vtUrl = `https://www.virustotal.com/api/v3/domains/${indicator}`;
        else if (isURL) vtUrl = `https://www.virustotal.com/api/v3/urls/${btoa(indicator).replace(/=/g, '')}`;
        promises.push(callAPI(vtUrl, { 'x-apikey': keys.vtApiKey }).then(data => ({ source: 'vt', data })));
    }

    if (keys.otxKey) {
        let otxType = isIP ? 'IPv4' : (isDomain ? 'hostname' : (isURL ? 'url' : 'file'));
        const otxHeaders = { 'X-OTX-API-KEY': keys.otxKey, 'User-Agent': 'SecurTee-Threat-Intel' };
        const otxUrl = `https://otx.alienvault.com/api/v1/indicators/${otxType}/${encodeURIComponent(indicator)}/general`;
        promises.push(callAPI(otxUrl, otxHeaders).then(async (data) => {
            if (data.error && data.error.includes('Invalid') && isDomain) {
                const fallbackUrl = `https://otx.alienvault.com/api/v1/indicators/domain/${encodeURIComponent(indicator)}/general`;
                return { source: 'otx', data: await callAPI(fallbackUrl, otxHeaders) };
            }
            return { source: 'otx', data };
        }));
    }

    if (keys.abuseKey && isIP) {
        promises.push(callAPI(`https://api.abuseipdb.com/api/v2/check?ipAddress=${indicator}`, { 'Key': keys.abuseKey, 'Accept': 'application/json' }).then(data => ({ source: 'abuseipdb', data })));
    }

    if (keys.netDbKey && (isIP || isDomain)) {
        const netUrl = isIP
            ? `https://networksdb.io/api/ip-info?ip=${indicator}&apikey=${keys.netDbKey}`
            : `https://networksdb.io/api/dns?domain=${indicator}&apikey=${keys.netDbKey}`;

        promises.push(callAPI(netUrl, { 'Accept': 'application/json' }).then(data => ({ source: 'networksdb', data })));
    }

    const results = await Promise.allSettled(promises);
    const combined = { indicator };
    results.forEach(res => { if (res.status === 'fulfilled') combined[res.value.source] = res.value.data; });

    setCache(indicator, combined);
    return combined;
}

async function callAPI(url, headers, timeout = 20000, _retryCount = 0) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
        const response = await fetch(url, { headers, signal: controller.signal, credentials: 'omit' });
        clearTimeout(timer);
        if (!response.ok) {
            if (response.status === 404) return { error: 'Not found' };
            if (response.status === 401 || response.status === 403) return { error: 'Auth failed' };
            if (response.status === 429) return { error: 'Rate limit' };
            return { error: `HTTP ${response.status}` };
        }
        return await response.json();
    } catch (err) {
        clearTimeout(timer);
        if (err.name === 'AbortError') return { error: 'Timeout' };
        return { error: err.message };
    }
}