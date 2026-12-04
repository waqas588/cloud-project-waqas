// Global application state
let findings = [];
let scanHistory = [];
let chartInstance = null;
let logPollInterval = null;
let currentModalVuln = null;

// Initialize Dashboard when DOM loads
document.addEventListener('DOMContentLoaded', () => {
  initRouting();
  initToggleListeners();
  initScanControls();
  initRemediationCenter();
  initDiagnostics();
  initSettings();
  initCharts();
  
  // Initial checks
  checkStatusSummary();
  startLogPolling();
});

// Sidebar navigation routing
function initRouting() {
  const menuItems = document.querySelectorAll('.menu-item');
  const tabs = document.querySelectorAll('.tab-content');
  const pageTitle = document.getElementById('page-title');

  menuItems.forEach(item => {
    item.addEventListener('click', () => {
      const targetTab = item.getAttribute('data-tab');
      
      // Update sidebar class
      menuItems.forEach(m => m.classList.remove('active'));
      item.classList.add('active');
      
      // Update visible tab
      tabs.forEach(t => t.classList.remove('active'));
      document.getElementById(`tab-${targetTab}`).classList.add('active');
      
      // Update page title text
      const titles = {
        'dashboard': 'Dashboard Overview',
        'scan-center': 'Security Scanning Center',
        'remediation-center': 'Vulnerability Remediation Center',
        'system-status': 'System Setup & Diagnostics',
        'config': 'Configuration Settings'
      };
      pageTitle.textContent = titles[targetTab] || 'Dashboard';
    });
  });
}

// Simple simulation switch handling
function initToggleListeners() {
  const simToggle = document.getElementById('sim-mode-toggle');
  simToggle.addEventListener('change', (e) => {
    addTerminalLog(`Switching environment mode: ${e.target.checked ? 'SIMULATION' : 'REAL AWS'} MODE`, 'warning');
  });
}

// Initial status summary checks
async function checkStatusSummary() {
  try {
    const response = await fetch('/api/status');
    const data = await response.json();
    
    // Update sidebar indicators
    const sidebarStatus = document.getElementById('sidebar-aws-status');
    const sidebarAccount = document.getElementById('sidebar-aws-account');
    
    if (data.aws_connected) {
      sidebarStatus.textContent = 'CONNECTED';
      sidebarStatus.className = 'badge badge-low';
      sidebarAccount.textContent = data.aws_account || 'Unknown';
      document.getElementById('sim-mode-toggle').checked = false;
      addTerminalLog(`Established AWS session for account ${data.aws_account} in region ${data.aws_region}`, 'success');
    } else {
      sidebarStatus.textContent = 'OFFLINE';
      sidebarStatus.className = 'badge badge-critical';
      sidebarAccount.textContent = 'N/A';
      document.getElementById('sim-mode-toggle').checked = true;
      addTerminalLog('No AWS connection active. Defaulting to Simulation Mode for demonstration.', 'warning');
    }
    
    // Update main stats panel details
    updateStatsGrid(data);
  } catch (error) {
    console.error('Error fetching initial status:', error);
  }
}

// Update Stats Cards
function updateStatsGrid(data) {
  document.getElementById('stat-region').textContent = data.aws_region || 'N/A';
  const accountDesc = document.getElementById('stat-account-desc');
  if (data.aws_connected) {
    accountDesc.textContent = `Account: ${data.aws_account}`;
  } else {
    accountDesc.textContent = 'Simulation Mode Active';
  }
}

// Chart.js implementation
function initCharts() {
  const ctx = document.getElementById('vulnChart').getContext('2d');
  
  chartInstance = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [{
        label: 'Vulnerabilities detected',
        data: [0, 0, 0, 0],
        backgroundColor: [
          'rgba(209, 50, 18, 0.4)',
          'rgba(255, 153, 0, 0.4)',
          'rgba(51, 153, 255, 0.4)',
          'rgba(29, 129, 2, 0.4)'
        ],
        borderColor: [
          '#d13212',
          '#ff9900',
          '#3399ff',
          '#1d8102'
        ],
        borderWidth: 1.5,
        borderRadius: 4
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          display: false
        }
      },
      scales: {
        y: {
          beginAtZero: true,
          grid: {
            color: 'rgba(255, 255, 255, 0.05)'
          },
          ticks: {
            color: '#a0aec0',
            stepSize: 1
          }
        },
        x: {
          grid: {
            display: false
          },
          ticks: {
            color: '#a0aec0'
          }
        }
      }
    }
  });
}

function updateCharts(critical, high, medium, low) {
  if (chartInstance) {
    chartInstance.data.datasets[0].data = [critical, high, medium, low];
    chartInstance.update();
  }
}

// Compute dynamic health score
function calculateSecurityScore(vulns) {
  if (vulns.length === 0) return 100;
  
  let deductions = 0;
  vulns.forEach(v => {
    const sev = (v.severity || 'medium').toUpperCase();
    if (sev === 'CRITICAL') deductions += 25;
    else if (sev === 'HIGH') deductions += 15;
    else if (sev === 'MEDIUM') deductions += 8;
    else if (sev === 'LOW') deductions += 3;
  });
  
  const score = Math.max(0, 100 - deductions);
  return Math.round(score);
}

// Update Radial Score Indicator
function updateRadialScore(score) {
  const circle = document.getElementById('score-radial-progress');
  const text = document.getElementById('score-radial-text');
  const desc = document.getElementById('score-radial-desc');
  const scoreBadge = document.getElementById('stat-score');
  
  text.textContent = `${score}%`;
  scoreBadge.textContent = `${score}/100`;
  
  let color = 'var(--status-success)';
  let descText = 'Excellent security posture. No high risks identified.';
  
  if (score < 50) {
    color = 'var(--status-error)';
    descText = 'Critical vulnerabilities require immediate action!';
  } else if (score < 85) {
    color = 'var(--status-warning)';
    descText = 'Unresolved vulnerabilities found. Review and remediate.';
  }
  
  circle.style.background = `conic-gradient(${color} ${score * 3.6}deg, var(--bg-tertiary) 0deg)`;
  circle.style.boxShadow = `0 0 20px ${color}1a`;
  desc.textContent = descText;
}

// Scan Center interactions
function initScanControls() {
  const startScanBtn = document.getElementById('start-scan-btn');
  const quickScanBtn = document.getElementById('header-scan-btn');
  const clearLogsBtn = document.getElementById('clear-logs-btn');
  
  const runScanHandler = async () => {
    const services = [];
    if (document.getElementById('scan-service-s3').checked) services.push('s3');
    if (document.getElementById('scan-service-iam').checked) services.push('iam');
    if (document.getElementById('scan-service-secrets').checked) services.push('secrets');
    
    if (services.length === 0) {
      alert('Please select at least one service to scan');
      return;
    }
    
    const useSim = document.getElementById('sim-mode-toggle').checked;
    const dryRun = document.getElementById('scan-control-dryrun').checked;
    const autoApprove = document.getElementById('scan-control-approve').checked;
    
    // Set UI loading state
    startScanBtn.disabled = true;
    startScanBtn.textContent = 'Scanning AWS Environment...';
    quickScanBtn.disabled = true;
    quickScanBtn.textContent = 'Scanning...';
    
    addTerminalLog(`--- Starting Security Scan: [${services.join(', ')}] (Simulation: ${useSim.toString().toUpperCase()}) ---`, 'info');
    
    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          services: services,
          use_simulation: useSim,
          dry_run: dryRun,
          auto_approve: autoApprove
        })
      });
      
      const results = await response.json();
      
      if (results.success) {
        findings = results.vulnerabilities || [];
        
        // Update stats
        document.getElementById('stat-vulnerabilities').textContent = results.total || 0;
        document.getElementById('stat-vuln-desc').textContent = `${results.critical || 0} Critical, ${results.high || 0} High`;
        
        const remStats = results.remediation || { successful: 0, failed: 0, skipped: 0 };
        document.getElementById('stat-remediations').textContent = `${remStats.successful} Fixed`;
        document.getElementById('stat-rem-desc').textContent = `${remStats.failed} failed, ${remStats.skipped} skipped`;
        
        // Render lists
        renderVulnerabilityTable();
        renderRemediationTable();
        
        // Render graphics
        const score = calculateSecurityScore(findings);
        updateRadialScore(score);
        updateCharts(results.critical || 0, results.high || 0, results.medium || 0, results.low || 0);
        
        document.getElementById('scan-time-indicator').textContent = `Last scanned: ${new Date().toLocaleTimeString()}`;
        
        addTerminalLog(`Scan completed successfully. Total findings: ${results.total}`, 'success');
        if (results.remediation && results.remediation.successful > 0) {
          addTerminalLog(`Autonomous Auto-Remediation complete: successfully applied ${results.remediation.successful} fixes.`, 'success');
        }
      } else {
        addTerminalLog(`Scan failed: ${results.error}`, 'error');
        alert(`Error running scan: ${results.error}`);
      }
    } catch (err) {
      console.error('Scan execution error:', err);
      addTerminalLog(`Scan error: ${err.message}`, 'error');
    } finally {
      startScanBtn.disabled = false;
      startScanBtn.textContent = '🚀 Start Security Scan';
      quickScanBtn.disabled = false;
      quickScanBtn.textContent = '⚡ Run Quick Scan';
    }
  };
  
  startScanBtn.addEventListener('click', runScanHandler);
  quickScanBtn.addEventListener('click', () => {
    // Navigate to Scan tab
    document.querySelector('[data-tab="scan-center"]').click();
    // Run scan
    setTimeout(runScanHandler, 200);
  });
  
  clearLogsBtn.addEventListener('click', () => {
    const terminal = document.getElementById('log-terminal');
    // Keep header
    terminal.innerHTML = `
      <div class="terminal-header">
        <div class="terminal-dots">
          <div class="terminal-dot dot-red"></div>
          <div class="terminal-dot dot-yellow"></div>
          <div class="terminal-dot dot-green"></div>
        </div>
        <span>codeguardian-logs</span>
      </div>
    `;
  });
}

// Log Terminal Polling
function startLogPolling() {
  if (logPollInterval) clearInterval(logPollInterval);
  
  logPollInterval = setInterval(async () => {
    try {
      const response = await fetch('/api/logs');
      const data = await response.json();
      if (data && data.logs && data.logs.length > 0) {
        data.logs.forEach(log => {
          let styleClass = 'log-info';
          if (log.toLowerCase().includes('error') || log.toLowerCase().includes('fail')) {
            styleClass = 'log-error';
          } else if (log.toLowerCase().includes('warning') || log.toLowerCase().includes('skip')) {
            styleClass = 'log-warning';
          } else if (log.toLowerCase().includes('success') || log.toLowerCase().includes('complete') || log.toLowerCase().includes('fixed')) {
            styleClass = 'log-success';
          }
          addTerminalLog(log, styleClass);
        });
      }
    } catch (err) {
      // Fail silently for log poll to avoid spamming console
    }
  }, 3000);
}

function addTerminalLog(text, level = 'log-info') {
  const terminal = document.getElementById('log-terminal');
  const entry = document.createElement('div');
  entry.className = `log-entry ${level}`;
  
  const timestamp = new Date().toLocaleTimeString();
  entry.textContent = `[${timestamp}] ${text}`;
  
  terminal.appendChild(entry);
  terminal.scrollTop = terminal.scrollHeight;
}

// Render Findings to Dashboard Table
function renderVulnerabilityTable() {
  const tbody = document.getElementById('dashboard-vuln-table');
  tbody.innerHTML = '';
  
  if (findings.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="6" style="text-align: center; color: var(--text-muted); padding: 32px;">
          No active vulnerabilities found.
        </td>
      </tr>
    `;
    return;
  }
  
  findings.forEach(vuln => {
    const tr = document.createElement('tr');
    
    const severity = (vuln.severity || 'MEDIUM').toUpperCase();
    const badgeColor = {
      'CRITICAL': 'badge-critical',
      'HIGH': 'badge-high',
      'MEDIUM': 'badge-medium',
      'LOW': 'badge-low'
    }[severity] || 'badge-low';
    
    tr.innerHTML = `
      <td><strong>${vuln.id}</strong></td>
      <td>${vuln.service}</td>
      <td style="font-family: monospace;">${vuln.resource_id}</td>
      <td><span class="badge ${badgeColor}">${vuln.risk_score || 'N/A'}</span></td>
      <td><span class="badge ${badgeColor}">${severity}</span></td>
      <td>
        <button class="btn btn-secondary btn-sm details-btn" data-id="${vuln.id}">View Details</button>
      </td>
    `;
    
    // Add detail listener
    tr.querySelector('.details-btn').addEventListener('click', () => {
      openDetailModal(vuln);
    });
    
    tbody.appendChild(tr);
  });
}

// Remediation Center Table Rendering
function renderRemediationTable() {
  const tbody = document.getElementById('remediation-table-body');
  tbody.innerHTML = '';
  
  if (findings.length === 0) {
    tbody.innerHTML = `
      <tr>
        <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 32px;">
          No scans run yet. Run a scan to discover vulnerabilities.
        </td>
      </tr>
    `;
    return;
  }
  
  findings.forEach(vuln => {
    const tr = document.createElement('tr');
    
    const severity = (vuln.severity || 'MEDIUM').toUpperCase();
    const severityClass = {
      'CRITICAL': 'badge-critical',
      'HIGH': 'badge-high',
      'MEDIUM': 'badge-medium',
      'LOW': 'badge-low'
    }[severity] || 'badge-low';
    
    // Status text
    let statusText = 'PENDING APPROVAL';
    let statusClass = 'badge-warning';
    
    if (vuln.remediated) {
      statusText = 'REMEDIATED';
      statusClass = 'badge-success';
    } else if (vuln.remediation_failed) {
      statusText = 'FAILED';
      statusClass = 'badge-error';
    }
    
    const isRemediated = vuln.remediated || false;
    
    tr.innerHTML = `
      <td><strong>${vuln.id}</strong></td>
      <td>${vuln.service}</td>
      <td style="font-family: monospace; font-size: 13px;">${vuln.resource_id}</td>
      <td>${vuln.title || vuln.issue}</td>
      <td><span class="badge ${severityClass}">${severity}</span></td>
      <td><span class="badge ${statusClass}">${statusText}</span></td>
      <td>
        <button class="btn btn-secondary btn-sm info-btn" data-id="${vuln.id}">View Details</button>
        <button class="btn btn-primary btn-sm fix-btn" data-id="${vuln.id}" ${isRemediated ? 'disabled' : ''}>
          ${isRemediated ? 'Fixed' : 'Remediate'}
        </button>
      </td>
    `;
    
    tr.querySelector('.info-btn').addEventListener('click', () => {
      openDetailModal(vuln);
    });
    
    const fixBtn = tr.querySelector('.fix-btn');
    fixBtn.addEventListener('click', () => {
      remediateSingleVulnerability(vuln.id, fixBtn);
    });
    
    tbody.appendChild(tr);
  });
}

function initRemediationCenter() {
  // Modal buttons setup
  const modal = document.getElementById('vuln-modal');
  const closeModalBtns = document.querySelectorAll('#close-modal-btn, #close-modal-btn2');
  const modalRemediateBtn = document.getElementById('modal-remediate-btn');
  
  closeModalBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      modal.classList.remove('active');
    });
  });
  
  // Close on outside click
  modal.addEventListener('click', (e) => {
    if (e.target === modal) modal.classList.remove('active');
  });
  
  modalRemediateBtn.addEventListener('click', () => {
    if (currentModalVuln) {
      modal.classList.remove('active');
      // Find row action button or trigger directly
      remediateSingleVulnerability(currentModalVuln.id, modalRemediateBtn);
    }
  });
}

// Trigger Remediation API
async function remediateSingleVulnerability(vulnId, triggerButton) {
  triggerButton.disabled = true;
  triggerButton.textContent = 'Fixing...';
  
  const useSim = document.getElementById('sim-mode-toggle').checked;
  addTerminalLog(`Initiating manual remediation for vulnerability ID: ${vulnId}`, 'info');
  
  try {
    const response = await fetch('/api/remediate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vulnerability_id: vulnId,
        use_simulation: useSim
      })
    });
    
    const result = await response.json();
    
    if (result.success) {
      addTerminalLog(`Remediation successful for ${vulnId}: ${result.action}`, 'success');
      
      // Update local array object
      const idx = findings.findIndex(v => v.id === vulnId);
      if (idx !== -1) {
        findings[idx].remediated = true;
        findings[idx].remediation_failed = false;
      }
      
      // Refresh views
      renderVulnerabilityTable();
      renderRemediationTable();
      
      // Re-evaluate health score
      const score = calculateSecurityScore(findings);
      updateRadialScore(score);
    } else {
      addTerminalLog(`Remediation failed for ${vulnId}: ${result.error}`, 'error');
      alert(`Remediation failed: ${result.error}`);
      
      // Update local status
      const idx = findings.findIndex(v => v.id === vulnId);
      if (idx !== -1) {
        findings[idx].remediated = false;
        findings[idx].remediation_failed = true;
      }
      
      renderRemediationTable();
    }
  } catch (err) {
    console.error('Remediation error:', err);
    addTerminalLog(`Remediation error: ${err.message}`, 'error');
  }
}

// Open detail panel modal
function openDetailModal(vuln) {
  currentModalVuln = vuln;
  const modal = document.getElementById('vuln-modal');
  
  document.getElementById('modal-resource').textContent = `[${vuln.service}] ${vuln.resource_id}`;
  document.getElementById('modal-issue').textContent = vuln.title || vuln.issue;
  
  const scoreBadge = document.getElementById('modal-score');
  scoreBadge.textContent = vuln.risk_score || 'N/A';
  
  // Update score colors
  const scoreVal = parseFloat(vuln.risk_score || 5);
  scoreBadge.className = 'nova-score-badge';
  if (scoreVal >= 9.0) scoreBadge.classList.add('badge-critical');
  else if (scoreVal >= 7.0) scoreBadge.classList.add('badge-high');
  else if (scoreVal >= 5.0) scoreBadge.classList.add('badge-medium');
  else scoreBadge.classList.add('badge-low');
  
  // Detailed impact and steps from Nova
  document.getElementById('modal-impact').innerHTML = vuln.impact || 'No details provided. Risk analysis is generated during scanner run.';
  
  const stepsContainer = document.getElementById('modal-steps');
  if (Array.isArray(vuln.remediation_steps) && vuln.remediation_steps.length > 0) {
    stepsContainer.innerHTML = vuln.remediation_steps.map((step, i) => `${i+1}. ${step}`).join('<br>');
  } else {
    stepsContainer.textContent = vuln.remediation_steps || '1. Access AWS Console\n2. Modify configurations according to company policies.';
  }
  
  // Rollback info
  const rollbackValue = document.getElementById('modal-rollback');
  if (vuln.rollback) {
    document.getElementById('modal-rollback-section').style.display = 'flex';
    rollbackValue.textContent = vuln.rollback;
  } else {
    document.getElementById('modal-rollback-section').style.display = 'none';
  }
  
  // Disable fix button if already remediated
  const fixBtn = document.getElementById('modal-remediate-btn');
  if (vuln.remediated) {
    fixBtn.disabled = true;
    fixBtn.textContent = 'Already Remediated';
  } else {
    fixBtn.disabled = false;
    fixBtn.textContent = 'Fix Vulnerability';
  }
  
  modal.classList.add('active');
}

// System status / setup check diagnostics page
function initDiagnostics() {
  const checkBtn = document.getElementById('refresh-status-btn');
  const container = document.getElementById('status-checks-container');
  
  const runChecks = async () => {
    checkBtn.disabled = true;
    checkBtn.textContent = 'Running Diagnostics...';
    container.innerHTML = `<div style="text-align: center; padding: 32px;"><span style="font-size: 24px;">🔄</span> Evaluating AWS Bedrock and credential structures...</div>`;
    
    try {
      const response = await fetch('/api/setup');
      const data = await response.json();
      
      container.innerHTML = '';
      
      for (const [name, result] of Object.entries(data)) {
        const item = document.createElement('div');
        item.className = 'status-check-item';
        
        const stateColorClass = result.success ? 'success' : 'error';
        const stateText = result.success ? 'Passed' : 'Failed';
        
        item.innerHTML = `
          <div class="status-check-info">
            <div class="status-check-name">${name}</div>
            <div class="status-check-msg">${result.message}</div>
          </div>
          <div class="status-check-indicator">
            <span class="indicator-dot ${stateColorClass}"></span>
            <span>${stateText}</span>
          </div>
        `;
        
        container.appendChild(item);
      }
    } catch (err) {
      console.error(err);
      container.innerHTML = `<div style="color: var(--status-error); text-align: center; padding: 16px;">Failed to verify settings: ${err.message}</div>`;
    } finally {
      checkBtn.disabled = false;
      checkBtn.textContent = 'Run Setup Diagnostics';
    }
  };
  
  checkBtn.addEventListener('click', runChecks);
}

// Settings Configuration management
function initSettings() {
  const saveBtn = document.getElementById('save-config-btn');
  
  // Load settings on startup
  const loadConfig = async () => {
    try {
      const response = await fetch('/api/config');
      const data = await response.json();
      
      document.getElementById('config-agent-name').value = data.AGENT_NAME || 'CodeGuardian';
      document.getElementById('config-nova-model').value = data.NOVA_MODEL_ID || 'amazon.nova-pro-v1:0';
      document.getElementById('config-region').value = data.AWS_REGION || 'us-east-1';
      document.getElementById('config-interval').value = data.SCAN_INTERVAL_MINUTES || '60';
      document.getElementById('config-auto-remediate').checked = data.AUTO_REMEDIATE || false;
      document.getElementById('config-require-approval').checked = data.REQUIRE_APPROVAL_FOR_CRITICAL || false;
      document.getElementById('config-slack-url').value = data.SLACK_WEBHOOK_URL || '';
    } catch (err) {
      console.error('Failed to load configs:', err);
    }
  };
  
  loadConfig();
  
  saveBtn.addEventListener('click', async () => {
    saveBtn.disabled = true;
    saveBtn.textContent = 'Saving...';
    
    const body = {
      AGENT_NAME: document.getElementById('config-agent-name').value,
      NOVA_MODEL_ID: document.getElementById('config-nova-model').value,
      AWS_REGION: document.getElementById('config-region').value,
      SCAN_INTERVAL_MINUTES: parseInt(document.getElementById('config-interval').value) || 60,
      AUTO_REMEDIATE: document.getElementById('config-auto-remediate').checked,
      REQUIRE_APPROVAL_FOR_CRITICAL: document.getElementById('config-require-approval').checked,
      SLACK_WEBHOOK_URL: document.getElementById('config-slack-url').value
    };
    
    try {
      const response = await fetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      
      const data = await response.json();
      if (data.success) {
        addTerminalLog('System configurations updated successfully.', 'success');
        alert('Configuration saved successfully!');
      } else {
        alert('Failed to save settings: ' + data.error);
      }
    } catch (err) {
      console.error(err);
      alert('Error updating configuration: ' + err.message);
    } finally {
      saveBtn.disabled = false;
      saveBtn.textContent = '💾 Save Configuration';
    }
  });
}
