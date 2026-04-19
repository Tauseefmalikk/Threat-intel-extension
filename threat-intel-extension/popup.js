document.addEventListener('DOMContentLoaded', () => {
    console.log("Popup loaded - SecurTee Engine Active");

    const sourceToggleBar = document.getElementById('sourceToggleBar');
    document.querySelectorAll('.tab').forEach(button => {
        button.addEventListener('click', () => {
            document.querySelectorAll('.tab').forEach(btn => btn.classList.remove('active'));
            document.querySelectorAll('.panel').forEach(panel => panel.classList.remove('active'));
            button.classList.add('active');
            const targetId = button.dataset.target;
            document.getElementById(targetId).classList.add('active');

            if (sourceToggleBar) {
                sourceToggleBar.style.display = (targetId === 'analysis' || targetId === 'bulk') ? 'block' : 'none';
            }
        });
    });

    const srcToggles = document.querySelectorAll('.src-toggle');
    chrome.storage.local.get(['disabledSources'], (result) => {
        const disabled = result.disabledSources || [];
        srcToggles.forEach(btn => {
            if (disabled.includes(btn.dataset.src)) {
                btn.classList.remove('active');
            }

            btn.addEventListener('click', () => {
                btn.classList.toggle('active');
                const isEnabled = btn.classList.contains('active');
                chrome.storage.local.get(['disabledSources'], (res) => {
                    let d = res.disabledSources || [];
                    if (isEnabled) d = d.filter(s => s !== btn.dataset.src);
                    else if (!d.includes(btn.dataset.src)) d.push(btn.dataset.src);
                    chrome.storage.local.set({ disabledSources: d });
                });
            });
        });
    });

    let localBulkTotal = 0;
    let localBulkCurrent = 0;
    const renderedIndicators = new Set();

    const DOM = {
        emptyState: document.getElementById('emptyState'),
        resultCard: document.getElementById('resultCard'),
        resultTarget: document.getElementById('resultTarget'),
        resultScore: document.getElementById('resultScore'),
        resultSubtitle: document.getElementById('resultSubtitle'),
        resultBar: document.getElementById('resultBar'),
        resultBadge: document.getElementById('resultBadge'),
        dType: document.getElementById('dType'),
        dCountry: document.getElementById('dCountry'),
        dLastSeen: document.getElementById('dLastSeen'),
        dCategory: document.getElementById('dCategory'),
        bulkProgress: document.getElementById('bulkProgress'),
        bulkCheckBtn: document.getElementById('bulkCheckBtn'),
        cancelBulkBtn: document.getElementById('cancelBulkBtn'),
        progressBar: document.getElementById('progressBar'),
        progressText: document.getElementById('progressText'),
        percentText: document.getElementById('percentText'),
        bulkResultList: document.getElementById('bulkResultList'),
        exportCsvBtn: document.getElementById('exportCsvBtn'),
        historyList: document.getElementById('historyList'),
        checkBtn: document.getElementById('checkBtn'),
        indicator: document.getElementById('indicator'),
        bulkIndicators: document.getElementById('bulkIndicators'),
        vtKey: document.getElementById('vtKey'),
        otxKey: document.getElementById('otxKey'),
        abuseKey: document.getElementById('abuseKey'),
        netDbKey: document.getElementById('netDbKey'),
        extractBtn: document.getElementById('extractBtn'),
        detailedResults: document.getElementById('detailedResults'),
    };

    let detailedSection = DOM.detailedResults;
    if (!detailedSection) {
        detailedSection = document.createElement('div');
        detailedSection.id = 'detailedResults';
        detailedSection.style.marginTop = '12px';
        document.getElementById('result').appendChild(detailedSection);
        DOM.detailedResults = detailedSection;
    }

    chrome.storage.local.get(
        ['vtApiKey', 'otxKey', 'abuseKey', 'netDbKey', 'lastResult', 'lastBulkResults', 'bulkStatus', 'bulkTotal', 'bulkCurrent', 'pendingIndicator'],
        (result) => {
            if (result.vtApiKey) DOM.vtKey.value = result.vtApiKey;
            if (result.otxKey) DOM.otxKey.value = result.otxKey;
            if (result.abuseKey) DOM.abuseKey.value = result.abuseKey;
            if (result.netDbKey) DOM.netDbKey.value = result.netDbKey;

            if (result.lastResult) displayResults(result.lastResult, true);

            localBulkTotal = result.bulkTotal || 0;
            localBulkCurrent = result.bulkCurrent || 0;

            if (result.lastBulkResults && Array.isArray(result.lastBulkResults)) {
                result.lastBulkResults.forEach(data => {
                    if (!renderedIndicators.has(data.indicator)) {
                        renderBulkSummaryRow(data);
                        renderedIndicators.add(data.indicator);
                    }
                });
            }

            if (result.bulkStatus === 'running') {
                updateBulkUIInProgress(localBulkCurrent, localBulkTotal);
            } else if (result.bulkStatus === 'completed') {
                if (DOM.exportCsvBtn) DOM.exportCsvBtn.style.display = 'block';
            }

            if (result.pendingIndicator) {
                DOM.indicator.value = result.pendingIndicator;
                chrome.storage.local.remove('pendingIndicator');
                DOM.checkBtn.click();
            }
        }
    );

    function showMessage(text, isError = false, isSuccess = false) {
        DOM.resultCard.classList.remove('active');
        DOM.emptyState.style.display = 'block';

        let color = "var(--text-secondary)";
        if (isError) color = "var(--danger)";
        if (isSuccess) color = "var(--safe)";

        DOM.emptyState.innerHTML = `
            <div style="color: ${color}; display: flex; flex-direction: column; align-items: center; gap: 6px;">
                <span style="font-weight: 600;">${text}</span>
            </div>
        `;
    }

    document.getElementById('saveKeys').addEventListener('click', () => {
        const keys = {
            vtApiKey: DOM.vtKey.value.trim(),
            otxKey: DOM.otxKey.value.trim(),
            abuseKey: DOM.abuseKey.value.trim(),
            netDbKey: DOM.netDbKey.value.trim()
        };
        chrome.storage.local.set(keys, () => {
            alert('Settings saved successfully.');
            document.querySelector('[data-target="analysis"]').click();
        });
    });

    document.getElementById('checkBtn').addEventListener('click', () => {
        const indicator = DOM.indicator.value.trim();
        if (!indicator) {
            showMessage('Enter an indicator to analyze.', true);
            return;
        }
        showMessage('Analyzing threat vectors...', false);
        chrome.runtime.sendMessage({ action: 'checkReputation', indicator }, (response) => {
            if (chrome.runtime.lastError) {
                showMessage(`System Error: ${chrome.runtime.lastError.message}`, true);
                return;
            }
            displayResults(response);
        });
    });

    document.getElementById('bulkCheckBtn').addEventListener('click', () => {
        const text = DOM.bulkIndicators.value.trim();
        if (!text) return alert('Enter indicators.');
        const indicators = text.split(/[\n,]+/).map(i => i.trim()).filter(i => i.length > 0);
        if (indicators.length === 0) return;

        DOM.bulkResultList.innerHTML = '';
        renderedIndicators.clear();
        DOM.exportCsvBtn.style.display = 'none';

        chrome.runtime.sendMessage({ action: 'startBulk', indicators }, () => {
            updateBulkUIInProgress(0, indicators.length);
        });
    });

    document.getElementById('cancelBulkBtn').addEventListener('click', () => {
        chrome.runtime.sendMessage({ action: 'cancelBulk' }, () => resetBulkUI());
    });

    function updateBulkUIInProgress(current, total) {
        DOM.bulkProgress.style.display = 'block';
        DOM.bulkCheckBtn.disabled = true;
        DOM.bulkCheckBtn.textContent = 'Analysing...';
        DOM.cancelBulkBtn.style.display = 'block';

        const percent = total > 0 ? Math.round((current / total) * 100) : 0;
        DOM.progressBar.style.width = `${percent}%`;
        DOM.progressText.textContent = `Processing ${current}/${total}`;
        DOM.percentText.textContent = `${percent}%`;
    }

    function resetBulkUI() {
        DOM.bulkCheckBtn.disabled = false;
        DOM.bulkCheckBtn.textContent = 'Start bulk analysis';
        DOM.cancelBulkBtn.style.display = 'none';

        chrome.storage.local.get(['bulkStatus', 'bulkResults', 'lastBulkResults'], (res) => {
            if (res.bulkStatus === 'completed') {
                DOM.progressBar.style.width = '100%';
                DOM.percentText.textContent = '100%';
                DOM.exportCsvBtn.style.display = 'block';

                const results = res.bulkResults || res.lastBulkResults || [];
                results.forEach(data => {
                    if (!renderedIndicators.has(data.indicator)) {
                        renderBulkSummaryRow(data);
                        renderedIndicators.add(data.indicator);
                    }
                });
            }
        });
    }

    function displayResults(data, isRestore = false) {
        if (!data || data.error) {
            showMessage(data?.error || 'Analysis failed.', true);
            return;
        }

        const emptyState = DOM.emptyState;
        const resultCard = DOM.resultCard;
        emptyState.style.display = 'none';
        resultCard.classList.add('active');

        const target = data.indicator;

        let riskScore = 0;
        let detections = 0;
        if (data.vt?.data?.attributes?.last_analysis_stats) {
            detections = data.vt.data.attributes.last_analysis_stats.malicious || 0;
            riskScore += Math.min(detections * 10, 50);
        }
        if (data.abuseipdb?.data?.abuseConfidenceScore) {
            riskScore += (data.abuseipdb.data.abuseConfidenceScore / 100) * 30;
        }
        if (data.otx?.pulse_info?.count) {
            riskScore += Math.min(data.otx.pulse_info.count * 5, 20);
        }
        riskScore = Math.round(riskScore);

        DOM.resultTarget.textContent = target;
        DOM.resultScore.textContent = riskScore;

        const status = getIndicatorStatus(data);

        const dataParts = [];
        if (data.vt && !hasApiError(data.vt)) dataParts.push(`${detections} VT detections`);
        if (data.otx && !hasApiError(data.otx)) dataParts.push(`${data.otx?.pulse_info?.count || 0} OTX pulses`);
        if (data.abuseipdb && !hasApiError(data.abuseipdb)) dataParts.push(`AbuseIPDB ${data.abuseipdb?.data?.abuseConfidenceScore || 0}%`);

        DOM.resultSubtitle.textContent = dataParts.length ? dataParts.join('  ·  ') : 'No source data available';
        DOM.resultSubtitle.style.color = '';

        DOM.resultBar.className = 'bar-fill ' + (status === 'threat' ? 'bar-danger' : 'bar-safe');
        DOM.resultBar.style.width = `${riskScore}%`;

        DOM.resultBadge.className = 'badge ' + (status === 'threat' ? 'badge-danger' : status === 'unknown' ? 'badge-unknown' : 'badge-safe');
        DOM.resultBadge.textContent = status === 'threat' ? 'High Risk' : status === 'unknown' ? 'Partial Analysis' : 'Low Risk';

        let type = 'Domain';
        if (/^(\d{1,3}\.){3}\d{1,3}$/.test(target)) type = 'IP Address';
        else if (/^[a-f0-9]{32,64}$/.test(target)) type = 'Hash';

        const country = data.networksdb?.country || data.vt?.data?.attributes?.country || 'N/A';
        const lastSeen = data.vt?.data?.attributes?.last_analysis_date
            ? new Date(data.vt.data.attributes.last_analysis_date * 1000).toLocaleDateString()
            : 'Recent';
        const category = data.vt?.data?.attributes?.categories?.[0] || (riskScore > 50 ? 'Malicious' : 'Informational');

        DOM.dType.textContent = type;
        DOM.dCountry.textContent = country;
        DOM.dLastSeen.textContent = lastSeen;
        DOM.dCategory.textContent = category;

        detailedSection.innerHTML = '';

        const createRow = (label, obj, check, msg, link) => {
            const row = document.createElement('div');
            row.style.cssText = 'background:var(--bg-surface); border:1px solid var(--border); border-radius:4px; padding:8px 10px; margin-bottom:6px; display:flex; justify-content:space-between; align-items:center; cursor:pointer;';

            const labelEl = document.createElement('div');
            labelEl.style.cssText = 'font-size:10px; color:var(--text-secondary); font-weight:600;';
            labelEl.textContent = label;

            const right = document.createElement('div');
            right.style.cssText = 'display:flex; align-items:center; gap:8px;';

            const valueEl = document.createElement('div');
            valueEl.style.cssText = 'font-size:10px; font-weight:700;';

            if (!obj) {
                return;
            } else if (hasApiError(obj)) {
                valueEl.style.color = '#94a3b8';
                valueEl.textContent = 'Rate limited';
            } else {
                const isCrit = check(obj);
                valueEl.style.color = isCrit ? 'var(--brand)' : 'var(--safe)';
                valueEl.textContent = msg(obj);
            }

            const linkEl = document.createElement('a');
            linkEl.href = link;
            linkEl.title = `Open ${label} report`;
            linkEl.style.cssText = 'display:flex; color:var(--text-tertiary);';
            linkEl.innerHTML = `<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path><polyline points="15 3 21 3 21 9"></polyline><line x1="10" y1="14" x2="21" y2="3"></line></svg>`;

            right.appendChild(valueEl);
            right.appendChild(linkEl);
            row.appendChild(labelEl);
            row.appendChild(right);

            row.addEventListener('click', (e) => {
                e.preventDefault();
                chrome.tabs.create({ url: link });
            });

            detailedSection.appendChild(row);
        };

        const targetEncoded = encodeURIComponent(target);
        createRow('VirusTotal', data.vt, (d) => d.data?.attributes?.last_analysis_stats?.malicious > 0, (d) => `${d.data?.attributes?.last_analysis_stats?.malicious || 0} Detections`, `https://www.virustotal.com/gui/search/${targetEncoded}`);
        createRow('AbuseIPDB', data.abuseipdb, (d) => d.data?.abuseConfidenceScore > 10, (d) => `Confidence: ${d.data?.abuseConfidenceScore || 0}%`, `https://www.abuseipdb.com/check/${targetEncoded}`);
        createRow('AlienVault OTX', data.otx, (d) => d.pulse_info?.count > 0, (d) => `${d.pulse_info?.count || 0} Pulses`, `https://otx.alienvault.com/browse/global/pulses?q=${targetEncoded}`);

        const isIP = /^(\d{1,3}\.){3}\d{1,3}$/.test(target);
        createRow('NetworksDB', data.networksdb, () => false, (d) => {
            return d.organisation?.name || d.network?.description || 'Data available';
        }, `https://networksdb.io/${isIP ? 'ip' : 'domain'}/${targetEncoded}`);


        if (!isRestore) {
            chrome.storage.local.set({ lastResult: data });
            saveToHistory(data);
        }
    }



    function hasApiError(sourceData) {
        return sourceData && typeof sourceData.error === 'string';
    }

    function getIndicatorStatus(data) {
        const vtOk = data.vt && !hasApiError(data.vt);
        const otxOk = data.otx && !hasApiError(data.otx);
        const abuseOk = data.abuseipdb && !hasApiError(data.abuseipdb);

        const hasAnyData = vtOk || otxOk || abuseOk;
        if (!hasAnyData) return 'unknown';

        const vtMalicious = vtOk ? (data.vt?.data?.attributes?.last_analysis_stats?.malicious || 0) : 0;
        const otxPulses = otxOk ? (data.otx?.pulse_info?.count || 0) : 0;
        const abuseScore = abuseOk ? (data.abuseipdb?.data?.abuseConfidenceScore || 0) : 0;

        if (vtMalicious > 0 || abuseScore > 20 || otxPulses > 2) return 'threat';

        if (!vtOk && data.vt) return 'unknown';

        return 'safe';
    }

    function renderBulkSummaryRow(data) {
        const row = document.createElement('div');
        row.className = 'bulk-row';
        row.style.cursor = 'pointer';

        const status = getIndicatorStatus(data);
        const badgeClass = status === 'threat' ? 'badge-danger' : status === 'unknown' ? 'badge-unknown' : 'badge-safe';
        const badgeText = status === 'threat' ? 'Threat' : status === 'unknown' ? 'Unknown' : 'Safe';
        const subText = status === 'threat' ? 'Threat detected'
            : status === 'unknown' ? 'Incomplete Data'
                : 'Clean / Safe';

        const indSpan = document.createElement('div');
        indSpan.className = 'mono';
        indSpan.style.cssText = 'font-size:10px; margin-bottom:2px;';
        indSpan.textContent = data.indicator;

        const subSpan = document.createElement('div');
        subSpan.style.cssText = `font-size:9px; color:${status === 'unknown' ? '#92400e' : 'var(--text-tertiary)'};`;
        subSpan.textContent = subText;

        const left = document.createElement('div');
        left.style.cssText = 'overflow:hidden; flex:1; margin-right:8px;';
        left.appendChild(indSpan);
        left.appendChild(subSpan);

        const badge = document.createElement('span');
        badge.className = `badge ${badgeClass}`;
        badge.textContent = badgeText;

        row.appendChild(left);
        row.appendChild(badge);

        row.addEventListener('click', () => {
            document.querySelector('[data-target="analysis"]').click();
            displayResults(data);
        });
        DOM.bulkResultList.appendChild(row);
    }

    function saveToHistory(data) {
        chrome.storage.local.get('scanHistory', (res) => {
            let history = res.scanHistory || [];
            history = history.filter(h => h.indicator !== data.indicator);
            history.unshift({ indicator: data.indicator, timestamp: new Date().toISOString(), fullData: data });
            if (history.length > 50) history.pop();
            chrome.storage.local.set({ scanHistory: history });
        });
    }

    function renderHistoryList() {
        chrome.storage.local.get('scanHistory', (res) => {
            const history = res.scanHistory || [];
            DOM.historyList.innerHTML = '';

            if (history.length === 0) {
                DOM.historyList.innerHTML = '<div class="empty">No recent activity found</div>';
                return;
            }

            const wrap = document.createElement('div');
            wrap.className = 'hist-wrap';

            const fragment = document.createDocumentFragment();
            history.forEach(entry => {
                const row = document.createElement('div');
                row.className = 'hist-row';
                row.style.cursor = 'pointer';
                const time = new Date(entry.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                row.innerHTML = `
                    <div class="mono" style="font-size:10px;">${entry.indicator}</div>
                    <div style="font-size:9px; color:var(--text-tertiary);">${time}</div>
                `;
                row.addEventListener('click', () => {
                    document.querySelector('[data-target="analysis"]').click();
                    displayResults(entry.fullData, true);
                });
                fragment.appendChild(row);
            });

            wrap.appendChild(fragment);
            DOM.historyList.appendChild(wrap);
        });
    }

    let storageDebounceTimer = null;
    let pendingChanges = {};

    chrome.storage.onChanged.addListener((changes, area) => {
        if (area !== 'local') return;

        Object.assign(pendingChanges, changes);

        clearTimeout(storageDebounceTimer);
        storageDebounceTimer = setTimeout(() => {
            const currentChanges = pendingChanges;
            pendingChanges = {};

            if (currentChanges.bulkCurrent || currentChanges.bulkTotal) {
                // Use values from the change event directly — no extra storage read needed
                const current = currentChanges.bulkCurrent?.newValue ?? localBulkCurrent;
                const total = currentChanges.bulkTotal?.newValue ?? localBulkTotal;
                localBulkCurrent = current;
                localBulkTotal = total;
                updateBulkUIInProgress(current, total);
            }

            if (currentChanges.bulkResults) {
                const results = currentChanges.bulkResults.newValue || [];
                results.forEach(data => {
                    if (!renderedIndicators.has(data.indicator)) {
                        renderBulkSummaryRow(data);
                        renderedIndicators.add(data.indicator);
                    }
                });
            }

            if (currentChanges.lastBulkItem && currentChanges.lastBulkItem.newValue) {
                const data = currentChanges.lastBulkItem.newValue;
                if (!renderedIndicators.has(data.indicator)) {
                    renderBulkSummaryRow(data);
                    renderedIndicators.add(data.indicator);
                }
            }

            if (currentChanges.bulkStatus) {
                const status = currentChanges.bulkStatus.newValue;
                if (status === 'completed' || status === 'idle') {
                    resetBulkUI();
                } else if (status === 'running') {
                    updateBulkUIInProgress(localBulkCurrent, localBulkTotal);
                }
            }

            if (currentChanges.scanHistory) renderHistoryList();

        }, 80);
    });

    document.getElementById('clearHistoryBtn').addEventListener('click', () => {
        chrome.storage.local.set({ scanHistory: [] });
    });

    document.getElementById('extractBtn').addEventListener('click', () => {
        chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
            if (!tabs[0]?.id) return;
            chrome.scripting.executeScript({
                target: { tabId: tabs[0].id },
                func: () => document.body.innerText
            }, (results) => {
                const text = results?.[0]?.result || '';
                const iocs = [...new Set([
                    ...(text.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) || []),
                    ...(text.match(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b/gi) || []).filter(d => d.includes('.')),
                    ...(text.match(/\b[a-f0-9]{32,64}\b/gi) || [])
                ])];

                if (iocs.length > 0) {
                    DOM.bulkIndicators.value = iocs.join('\n');
                    DOM.extractBtn.textContent = `Found ${iocs.length}`;
                    setTimeout(() => DOM.extractBtn.textContent = 'Extract from page', 2000);
                } else {
                    alert("No indicators found on this page.");
                }
            });
        });
    });

    document.getElementById('exportCsvBtn').addEventListener('click', () => {
        chrome.storage.local.get('bulkResults', (res) => {
            const results = res.bulkResults || [];
            if (results.length === 0) return;

            let csv = 'Indicator,Type,Risk Score,Reputation,VT Detections,Abuse Confidence,Total Reports,Last Reported,OTX Pulses,ISP,Org/ASN,Usage Type,CIDR,Tags,Country,Report Link\n';
            results.forEach(r => {
                const ind = r.indicator;
                let type = 'Unknown';
                if (/^(\d{1,3}\.){3}\d{1,3}$/.test(ind)) type = 'IP';
                else if (/^[a-fA-F0-9]{32,64}$/.test(ind)) type = 'Hash';
                else if (ind.includes('/')) type = 'URL';
                else type = 'Domain';

                let score = 0;
                if (r.vt?.data?.attributes?.last_analysis_stats) score += Math.min((r.vt.data.attributes.last_analysis_stats.malicious || 0) * 10, 50);
                if (r.abuseipdb?.data?.abuseConfidenceScore) score += (r.abuseipdb.data.abuseConfidenceScore / 100) * 30;
                if (r.otx?.pulse_info?.count) score += Math.min(r.otx.pulse_info.count * 5, 20);
                score = Math.round(score);

                const reputation = r.vt?.data?.attributes?.reputation ?? 'N/A';
                const vtDetections = r.vt?.data?.attributes?.last_analysis_stats?.malicious || 0;
                const abuseScore = r.abuseipdb?.data?.abuseConfidenceScore ? `${r.abuseipdb.data.abuseConfidenceScore}%` : '0%';
                const totalReports = r.abuseipdb?.data?.totalReports || 0;
                const lastReported = r.abuseipdb?.data?.lastReportedAt || r.vt?.data?.attributes?.last_analysis_date || 'N/A';
                const otxPulses = r.otx?.pulse_info?.count || 0;
                const isp = (r.abuseipdb?.data?.isp || 'N/A').replace(/,/g, '');
                const usageType = r.abuseipdb?.data?.usageType || 'N/A';

                let org = 'N/A';
                let cidr = 'N/A';
                let country = r.vt?.data?.attributes?.country || 'N/A';
                if (r.networksdb) {
                    org = (r.networksdb.organisation?.name || r.networksdb.network?.description || 'N/A').replace(/,/g, '');
                    cidr = r.networksdb.network?.cidr || 'N/A';
                    if (country === 'N/A') country = r.networksdb.country || r.networksdb.organisation?.country || 'N/A';
                }

                const tagsList = [...(r.vt?.data?.attributes?.tags || []), ...(r.otx?.tags || [])];
                const tags = tagsList.length > 0 ? `"${tagsList.join(', ')}"` : 'N/A';
                const reportLink = `https://www.virustotal.com/gui/search/${encodeURIComponent(ind)}`;

                const q = (v) => `"${String(v).replace(/"/g, '""')}"`;

                csv += `${q(ind)},${q(type)},${q(score + '/100')},${q(reputation)},${q(vtDetections)},${q(abuseScore)},${q(totalReports)},${q(lastReported)},${q(otxPulses)},${q(isp)},${q(org)},${q(usageType)},${q(cidr)},${q(tags)},${q(country)},${q(reportLink)}\n`;
            });

            const blob = new Blob([csv], { type: 'text/csv' });
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `comprehensive_threat_report_${Date.now()}.csv`;
            a.click();
            setTimeout(() => window.URL.revokeObjectURL(url), 100);
        });
    });

    renderHistoryList();
});