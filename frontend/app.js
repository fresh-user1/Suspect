// ==========================================
// API CONFIGURATION
// ==========================================
const API_BASE_URL = window.location.hostname === 'localhost' 
    ? 'http://localhost:3000/api' 
    : 'https://suspected.dev/api';  // Change when deploying

// ==========================================
// BROWSER CONSOLE DEBUG COMMANDS
// ==========================================
// Paste these in the browser DevTools console to diagnose API issues.
// API_BASE_URL is defined in this script scope and available in the console
// when the page is open. Alternatively, replace API_BASE_URL with the
// literal URL: 'https://suspected.dev/api' (production) or
// 'http://localhost:3000/api' (local development).
//
//   // 1. Check API health and database status:
//   fetch(API_BASE_URL + '/health').then(r => r.json()).then(console.log)
//
//   // 2. Fetch verified wallet list:
//   fetch(API_BASE_URL + '/wallets?status=verified&limit=5').then(r => r.json()).then(console.log)
//
//   // 3. Check CORS headers (look for Access-Control-Allow-Origin):
//   fetch(API_BASE_URL + '/health').then(r => { console.log([...r.headers]); return r.json(); }).then(console.log)
//
//   // 4. Inspect last API error:
//   fetch(API_BASE_URL + '/wallets?status=verified&limit=5').then(r => r.ok ? r.json() : r.json().then(e => { throw e; })).then(console.log).catch(console.error)

// ==========================================
// AUTO-REFRESH CONFIGURATION
// ==========================================
let walletRefreshInterval = null;
let isLoadingWallets = false;
const WALLET_REFRESH_INTERVAL_MS = 30000; // Refresh every 30 seconds

// ==========================================
// UTILITY FUNCTIONS
// ==========================================

function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#x27;');
}

/**
 * safeInnerHtml(element, content, options)
 * XSS-safe innerHTML replacement that:
 *   - Strips all HTML tags except those in allowedTags
 *   - Removes all event-handler attributes (onclick, onerror, etc.) from allowed tags
 *   - Returns the element for chaining
 *
 * Unit test examples:
 *   safeInnerHtml(el, '<strong>Safe</strong>')
 *     → el.innerHTML === '<strong>Safe</strong>'
 *   safeInnerHtml(el, '<em>Click</em>')
 *     → el.innerHTML === '<em>Click</em>'
 *   safeInnerHtml(el, '<strong onclick="evil()">Hi</strong>')
 *     → el.innerHTML === '<strong>Hi</strong>'
 *   safeInnerHtml(el, '<script>alert(1)<\/script>text')
 *     → el.innerHTML === 'text'
 *   safeInnerHtml(el, '<img onerror="evil()" src="x">')
 *     → el.innerHTML === ''
 *   safeInnerHtml(el, '<strong>A</strong>', { allowedTags: [] })
 *     → el.innerHTML === 'A'
 */
function safeInnerHtml(element, content, options) {
    const allowedTags = (options && Array.isArray(options.allowedTags))
        ? options.allowedTags
        : ['strong', 'em', 'br', 'code'];

    // Raw-text elements whose inner text must never be surfaced
    const RAW_TEXT_TAGS = ['script', 'style', 'template', 'textarea', 'noscript'];

    // Parse the content in an inert <template> to avoid script execution
    const tmpl = document.createElement('template');
    tmpl.innerHTML = content; // sc-ok — inert <template> element; scripts inside cannot execute
    const fragment = tmpl.content;

    // Process in reverse document order so children are handled before parents
    const allElements = Array.from(fragment.querySelectorAll('*')).reverse();
    allElements.forEach(function(el) {
        if (!el.parentNode) return; // already detached
        const tag = el.tagName.toLowerCase();
        if (!allowedTags.includes(tag)) {
            if (RAW_TEXT_TAGS.includes(tag)) {
                // Remove raw-text elements entirely — never expose their source text
                el.parentNode.removeChild(el);
            } else {
                // Unwrap: move children up to replace the disallowed element
                while (el.firstChild) {
                    el.parentNode.insertBefore(el.firstChild, el);
                }
                el.parentNode.removeChild(el);
            }
            return;
        }
        // Strip all attributes from allowed elements (kills event handlers).
        // For <a> elements, preserve a validated href and enforce safe link attributes.
        if (tag === 'a') {
            const rawHref = (el.getAttribute('href') || '').trim();
            // Allow only safe URL schemes and safe relative paths.
            // The negative lookahead blocks root-relative paths that begin with a
            // scheme-like sequence (e.g. /javascript:) or a protocol-relative URL (//).
            const safeHref = /^(https?:\/\/|mailto:|#|\/(?![a-z][a-z0-9+\-.]*:|\/))/.test(rawHref) ? rawHref : '';
            Array.from(el.attributes).forEach(function(attr) { el.removeAttribute(attr.name); });
            if (safeHref) {
                el.setAttribute('href', safeHref);
                // Enforce noopener noreferrer and new-tab for all absolute external URLs
                if (/^https?:\/\//.test(safeHref)) {
                    el.setAttribute('target', '_blank');
                    el.setAttribute('rel', 'noopener noreferrer');
                }
            }
        } else {
            Array.from(el.attributes).forEach(function(attr) {
                el.removeAttribute(attr.name);
            });
        }
    });

    element.innerHTML = '';
    element.appendChild(fragment);
    return element;
}

function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

// ==========================================
// THEME TOGGLE
// ==========================================

function initThemeToggle(buttonId) {
    const themeToggle = document.getElementById(buttonId);
    if (!themeToggle) return;
    
    const themeIcon = themeToggle.querySelector('i');
    const currentTheme = localStorage.getItem('theme') || 'dark';
    
    function updateAriaLabel(isLightMode) {
        themeToggle.setAttribute('aria-label', isLightMode ? 'Switch to dark mode' : 'Switch to light mode');
    }
    
    if (currentTheme === 'light') {
        document.body.classList.add('light-mode');
        if (themeIcon) {
            themeIcon.classList.remove('fa-moon');
            themeIcon.classList.add('fa-sun');
        }
        updateAriaLabel(true);
    } else {
        updateAriaLabel(false);
    }

    themeToggle.addEventListener('click', function(e) {
        e.preventDefault();
        e.stopPropagation();
        
        document.body.classList.toggle('light-mode');
        
        const allIcons = document.querySelectorAll('.theme-toggle i');
        
        if (document.body.classList.contains('light-mode')) {
            allIcons.forEach(icon => {
                icon.classList.remove('fa-moon');
                icon.classList.add('fa-sun');
            });
            localStorage.setItem('theme', 'light');
            updateAriaLabel(true);
        } else {
            allIcons.forEach(icon => {
                icon.classList.remove('fa-sun');
                icon.classList.add('fa-moon');
            });
            localStorage.setItem('theme', 'dark');
            updateAriaLabel(false);
        }
    });
}

// ==========================================
// MOBILE MENU
// ==========================================

function toggleMenu() {
    const nav = document.getElementById('navLinks');
    const toggle = document.getElementById('menuToggle');
    const isExpanded = nav.classList.toggle('active');
    if (toggle) {
        toggle.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
    }
}

// ==========================================
// HERO EFFECTS
// ==========================================

// Particle Effect
(function() {
    const canvas = document.getElementById('hero-canvas');
    if (!canvas) return;
    
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    let particles = [];
    let animationFrameId;
    
    function resizeCanvas() {
        canvas.width = canvas.offsetWidth;
        canvas.height = canvas.offsetHeight;
    }
    resizeCanvas();
    window.addEventListener('resize', resizeCanvas);
    
    class Particle {
        constructor() {
            this.x = Math.random() * canvas.width;
            this.y = Math.random() * canvas.height;
            this.size = Math.random() * 2 + 1;
            this.speedX = (Math.random() - 0.5) * 0.5;
            this.speedY = (Math.random() - 0.5) * 0.5;
        }
        
        update() {
            this.x += this.speedX;
            this.y += this.speedY;
            
            if (this.x > canvas.width) this.x = 0;
            if (this.x < 0) this.x = canvas.width;
            if (this.y > canvas.height) this.y = 0;
            if (this.y < 0) this.y = canvas.height;
        }
        
        draw() {
            ctx.fillStyle = 'rgba(255, 69, 0, 0.3)';
            ctx.beginPath();
            ctx.arc(this.x, this.y, this.size, 0, Math.PI * 2);
            ctx.fill();
        }
    }
    
    function initParticles() {
        particles = [];
        const particleCount = Math.min(50, Math.floor(canvas.width * canvas.height / 10000));
        for (let i = 0; i < particleCount; i++) {
            particles.push(new Particle());
        }
    }
    
    function animate() {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        particles.forEach(particle => {
            particle.update();
            particle.draw();
        });
        animationFrameId = requestAnimationFrame(animate);
    }
    
    initParticles();
    animate();
    
    window.addEventListener('resize', () => {
        resizeCanvas();
        initParticles();
    });
})();

// Typing Effect
(function() {
    const subtitleElement = document.getElementById('hero-subtitle-text');
    if (!subtitleElement) return;
    
    const text = 'Manual Verification • Community Driven';
    let index = 0;
    
    const cursor = document.createElement('span');
    cursor.className = 'typing-cursor';
    
    function typeText() {
        if (index < text.length) {
            subtitleElement.textContent = text.substring(0, index + 1);
            index++;
            setTimeout(typeText, 50);
        } else {
            subtitleElement.appendChild(cursor);
        }
    }
    
    setTimeout(typeText, 500);
})();

// ==========================================
// LAZY LOADING
// ==========================================

document.addEventListener('DOMContentLoaded', function() {
    const lazyLoadSections = document.querySelectorAll('section:not(#hero)');
    
    const sectionObserver = new IntersectionObserver((entries, observer) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                entry.target.classList.add('lazy-loaded');
                observer.unobserve(entry.target);
            }
        });
    }, {
        rootMargin: '50px',
        threshold: 0.1
    });
    
    lazyLoadSections.forEach(section => {
        section.style.opacity = '0';
        section.style.transform = 'translateY(20px)';
        section.style.transition = 'opacity 0.6s ease, transform 0.6s ease';
        sectionObserver.observe(section);
    });
    
    const style = document.createElement('style');
    style.textContent = `
        .lazy-loaded {
            opacity: 1 !important;
            transform: translateY(0) !important;
        }
    `;
    document.head.appendChild(style);
});

// ==========================================
// API: LOAD VERIFIED WALLETS
// ==========================================

/**
 * Announces a brief wallet-loading status to screen readers via the
 * visually-hidden live region (WCAG 4.1.3 — Status Messages).
 * Resets after 1 s so the same message can re-trigger on next refresh.
 */
function announceWalletStatus(message) {
    const announcer = document.getElementById('wallet-status-announce');
    if (!announcer) return;
    announcer.textContent = message;
    // Use a 3 s delay so screen readers have time to finish reading before the
    // text is cleared — allowing the same message to re-trigger on next refresh.
    setTimeout(function() { announcer.textContent = ''; }, 3000);
}

async function loadVerifiedWallets() {
    // Prevent overlapping requests
    if (isLoadingWallets) return;
    
    const container = document.getElementById('wallet-list-container');
    if (!container) return;
    
    isLoadingWallets = true;
    
    try {
        const response = await fetch(`${API_BASE_URL}/wallets?status=verified&limit=5`);
        
        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }
        
        const result = await response.json();
        
        if (!result.success || !result.data || result.data.length === 0) {
            container.innerHTML = `
                <div class="loading-container">
                    <i class="fa-solid fa-database" style="font-size: 3rem; opacity: 0.5;"></i>
                    <h3>Database Being Populated</h3>
                    <p>First verified cases will appear here soon.<br>Help us by submitting suspicious wallet reports.</p>
                    <a href="#submit-report" class="btn btn-primary" style="margin-top: 20px;">
                        <i class="fa-solid fa-flag"></i> Submit Report
                    </a>
                </div>
            `;
            announceWalletStatus('Wallet database is being populated. No entries yet.');
            return;
        }
        
        container.innerHTML = `
            <div class="wallet-table-wrapper">
                <table class="wallet-table">
                    <thead>
                        <tr>
                            <th>Case #</th>
                            <th>Wallet Address</th>
                            <th>Token Address</th>
                            <th>Tx Hash</th>
                            <th>Description</th>
                            <th>Status</th>
                            <th>Risk Score</th>
                            <th>Premium</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${result.data.map(wallet => createWalletRow(wallet)).join('')}
                    </tbody>
                </table>
            </div>
        `;
        announceWalletStatus(`Wallet database updated. ${result.data.length} verified ${result.data.length === 1 ? 'wallet' : 'wallets'} loaded.`);
        
    } catch (error) {
        console.error('Failed to load wallets:', error);
        container.innerHTML = `
            <div class="error-container">
                <i class="fa-solid fa-triangle-exclamation"></i>
                <h3>Connection Error</h3>
                <p>Failed to connect to database.<br>Please refresh or try again later.</p>
                <button type="button" id="retryLoadBtn" class="btn btn-outline" style="margin-top: 15px;" aria-label="Retry loading wallets">
                    <i class="fa-solid fa-rotate-right"></i> Retry
                </button>
            </div>
        `;
        announceWalletStatus('Error loading wallet database. Please retry.');
        const retryBtn = document.getElementById('retryLoadBtn');
        if (retryBtn) {
            retryBtn.addEventListener('click', loadVerifiedWallets);
        }
    } finally {
        isLoadingWallets = false;
    }
}

// ==========================================
// AUTO-REFRESH FUNCTION
// ==========================================

function startWalletAutoRefresh() {
    // Clear any existing interval to prevent duplicates
    if (walletRefreshInterval) {
        clearInterval(walletRefreshInterval);
    }
    
    // Load wallets immediately on first call
    loadVerifiedWallets();
    
    // Set up auto-refresh every 5 seconds
    walletRefreshInterval = setInterval(() => {
        loadVerifiedWallets();
    }, WALLET_REFRESH_INTERVAL_MS);
}

function stopWalletAutoRefresh() {
    if (walletRefreshInterval) {
        clearInterval(walletRefreshInterval);
        walletRefreshInterval = null;
    }
}

function createWalletRow(wallet) {
    const txHash = wallet.evidence?.txHash ?? '';
    // Validate txHash is a safe base58 string before using in URL
    const safeTxHash = /^[1-9A-HJ-NP-Za-km-z]{8,}$/.test(txHash) ? escapeHtml(txHash) : '';
    const txLink = safeTxHash
        ? `<a href="https://solscan.io/tx/${safeTxHash}" target="_blank" rel="noopener noreferrer" class="wallet-table-link">${safeTxHash.substring(0, 8)}...${safeTxHash.substring(safeTxHash.length - 8)}</a>`
        : '—';
    const statusClass = wallet.status === 'verified' ? 'status-confirmed' : 'status-suspicious';
    // Safe base58 wallet address for use as a data attribute (button click handler reads it)
    const safeAddr = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(wallet.walletAddress || '')
        ? escapeHtml(wallet.walletAddress)
        : '';

    const premiumCell = safeAddr ? `
        <div class="premium-unlock" data-pu-wallet="${safeAddr}">
            <div class="premium-unlock-locked">
                <button class="btn-unlock-premium" data-wallet="${safeAddr}"
                        aria-label="Unlock premium forensic data for wallet ${safeAddr}"
                        aria-describedby="pu-tt-${safeAddr}">
                    🔒 Unlock $0.11 via x402
                </button>
                <span class="pu-tooltip-wrap">
                    <button class="pu-tooltip-trigger" aria-label="What you get with premium data" type="button">ⓘ</button>
                    <span class="pu-tooltip-content" id="pu-tt-${safeAddr}" role="tooltip">
                        Unlock 6 premium data points: Add Liquidity Value, Remove Liquidity Value,
                        Wallet Funding Source, Tokens Created (with Solscan links),
                        Forensic Notes, and Cross-Project Risk Links.
                    </span>
                </span>
            </div>
        </div>` : '—';

    const detailRow = safeAddr ? `
        <tr class="premium-detail-row" data-pu-detail="${safeAddr}">
            <td colspan="8"><div class="premium-card" data-pu-card="${safeAddr}"></div></td>
        </tr>` : '';

    return `
        <tr>
            <td>${escapeHtml(wallet.caseNumber) || '—'}</td>
            <td>${escapeHtml(wallet.walletAddress) || '—'}</td>
            <td>${escapeHtml(wallet.tokenAddress) || '—'}</td>
            <td>${txLink}</td>
            <td>${escapeHtml(wallet.evidence?.description) || '—'}</td>
            <td><span class="status-badge ${statusClass}">${escapeHtml(wallet.status) || '—'}</span></td>
            <td>${escapeHtml(wallet.riskScore) || '—'}</td>
            <td>${premiumCell}</td>
        </tr>
        ${detailRow}
    `;
}

// ==========================================
// PREMIUM FORENSICS UNLOCK (x402 payment)
// ==========================================

/**
 * loadX402Sdk()
 *
 * Ensures the x402gateway.io SDK is available.
 * If the SDK is already functional, resolves immediately.
 * Otherwise injects a fresh <script> tag (the static tag in <head> may have already
 * fired its load/error event before this function runs, so attaching listeners to it
 * would never resolve; injecting a new element guarantees the events fire correctly).
 */
function loadX402Sdk() {
    return new Promise(function(resolve, reject) {
        // Fast path: SDK already available
        if (typeof window.x402 !== 'undefined' && typeof window.x402.requestPayment === 'function') {
            resolve();
            return;
        }
        // The static <script> in <head> is synchronous; by the time the user clicks,
        // its load/error event has already fired and re-attaching listeners would hang.
        // Inject a fresh element so the events are guaranteed to trigger.
        const script = document.createElement('script');
        script.src = 'https://cdn.x402gateway.io/sdk/v1/x402.min.js';
        // SECURITY: Include SRI hash to prevent supply-chain attacks via dynamic script injection.
        // This must match the integrity hash on the static <script> tag in index.html.
        script.integrity = 'sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC';
        script.crossOrigin = 'anonymous';
        script.referrerPolicy = 'no-referrer';
        script.addEventListener('load', resolve);
        script.addEventListener('error', function() {
            reject(new Error('x402 SDK failed to load'));
        });
        document.head.appendChild(script);
    });
}

/**
 * unlockPremiumData(walletAddress)
 *
 * Initiates an x402 micropayment flow for the given wallet address:
 *   1. Ensures the x402gateway.io SDK is available (loads it dynamically if absent).
 *   2. Calls POST /api/wallets/:address/premium/access (expects 402 on first attempt).
 *   3. Uses the x402gateway.io SDK to fulfill the payment requirement.
 *   4. Retries the request with the payment token in the x402-payment header.
 *   5. Renders the returned premiumForensics data in an inline premium card.
 *
 * Component state is managed via the .premium-unlock[data-pu-wallet] container so
 * that each row independently tracks locked / loading / error / success.
 */
async function unlockPremiumData(walletAddress) {
    const puContainer = document.querySelector(
        `.premium-unlock[data-pu-wallet="${CSS.escape(walletAddress)}"]`
    );
    const announcer = document.getElementById('premium-payment-announce');

    function setPuState(html) {
        if (puContainer) puContainer.innerHTML = html; // sc-ok — html is constructed internally with escapeHtml() applied to all user values
    }

    function announce(msg) {
        if (!announcer) return;
        announcer.textContent = msg;
        setTimeout(function() { announcer.textContent = ''; }, 4000);
    }

    // Transition to loading state
    setPuState(
        '<div class="premium-unlock-loading">' +
            '<span class="pu-spinner" aria-hidden="true"></span>' +
            ' Processing payment\u2026' +
        '</div>'
    );
    announce('Initiating x402 payment for premium forensic data.');

    try {
        // Step 0: ensure SDK is available (dynamic loading fallback)
        await loadX402Sdk();

        if (typeof window.x402 === 'undefined' || typeof window.x402.requestPayment !== 'function') {
            setPuState(
                '<div class="premium-unlock-error">' +
                    '<span class="premium-unlock-error-msg">\u26a0 x402 SDK unavailable. Please refresh.</span>' +
                '</div>'
            );
            announce('Payment SDK could not be loaded. Please refresh the page.');
            return;
        }

        const endpoint = `${API_BASE_URL}/wallets/${encodeURIComponent(walletAddress)}/premium/access`;

        // Step 1: probe the endpoint — expect a 402 with payment details
        const probeRes = await fetch(endpoint, { method: 'POST' });

        let paymentToken = null;

        if (probeRes.status === 402) {
            // Step 2: read required amount from 402 response (avoids frontend/backend drift)
            const payReq = await probeRes.json().catch(function() { return {}; });
            const requiredAmount = typeof payReq.requiredAmountUSD === 'number'
                ? payReq.requiredAmountUSD
                : 0.11;

            announce('Payment required. Opening x402 payment dialog.');
            paymentToken = await window.x402.requestPayment({
                amount:    requiredAmount,
                currency:  'USD',
                recipient: 'suspected.dev',
                memo:      `Premium forensic data: ${walletAddress}`
            });

        } else if (probeRes.ok) {
            // Payment not required (e.g. already authorized) — use the direct response
            const data = await probeRes.json();
            renderPremiumCard(walletAddress, data);
            setPuState('<div class="premium-unlock-success">\u2713 Unlocked \u2014 see below</div>');
            announce('Premium forensic data unlocked successfully.');
            return;

        } else {
            const err = await probeRes.json().catch(function() { return {}; });
            const safeMsg = escapeHtml(err.message || 'Unexpected error');
            setPuState(
                '<div class="premium-unlock-error">' +
                    `<span class="premium-unlock-error-msg">\u26a0 ${safeMsg}</span>` +
                    `<button class="btn-premium-retry" data-wallet="${escapeHtml(walletAddress)}">\u21a9 Retry</button>` +
                '</div>'
            );
            announce(`Payment error: ${err.message || 'Unexpected error'}`);
            return;
        }

        // Step 3: retry with the payment token
        announce('Payment confirmed. Fetching premium data\u2026');
        const paidRes = await fetch(endpoint, {
            method:  'POST',
            headers: { 'x402-payment': paymentToken }
        });

        if (!paidRes.ok) {
            const err = await paidRes.json().catch(function() { return {}; });
            const safeMsg = escapeHtml(err.message || 'Verification error');
            setPuState(
                '<div class="premium-unlock-error">' +
                    `<span class="premium-unlock-error-msg">\u26a0 Payment failed: ${safeMsg}</span>` +
                    `<button class="btn-premium-retry" data-wallet="${escapeHtml(walletAddress)}">\u21a9 Retry</button>` +
                '</div>'
            );
            announce(`Payment verification failed: ${err.message || 'Verification error'}`);
            return;
        }

        const data = await paidRes.json();
        renderPremiumCard(walletAddress, data);
        setPuState('<div class="premium-unlock-success">\u2713 Unlocked \u2014 see below</div>');
        announce('Premium forensic data unlocked successfully.');

    } catch (error) {
        const safeMsg = escapeHtml(error.message || 'Unknown error');
        setPuState(
            '<div class="premium-unlock-error">' +
                `<span class="premium-unlock-error-msg">\u26a0 ${safeMsg}</span>` +
                `<button class="btn-premium-retry" data-wallet="${escapeHtml(walletAddress)}">\u21a9 Retry</button>` +
            '</div>'
        );
        announce(`Unlock failed: ${error.message || 'Unknown error'}`);
    }
}

/**
 * renderPremiumCard(walletAddress, data)
 *
 * Renders all six premium forensics fields into the wallet's detail row.
 *
 * Security:
 *   - Every free-text field is passed through escapeHtml() before insertion.
 *   - Token addresses in tokensCreated are validated against the Solana Base58
 *     address regex before being rendered as <a> links; invalid values are
 *     rendered as escaped plain text instead.
 *   - Cross-project link entries may carry a "ADDR:RISK" format; the address
 *     portion is independently validated and the risk badge is from a hard-coded
 *     allow-list, so no user-supplied value reaches the DOM unescaped.
 */
function renderPremiumCard(walletAddress, data) {
    const detailRow = document.querySelector(
        `.premium-detail-row[data-pu-detail="${CSS.escape(walletAddress)}"]`
    );
    const card = document.querySelector(
        `.premium-card[data-pu-card="${CSS.escape(walletAddress)}"]`
    );
    if (!detailRow || !card) return;

    const pf = data.premiumForensics;
    if (!pf) {
        card.innerHTML =
            '<p style="color:var(--text-muted);font-size:0.85rem;">' +
                'No premium forensic data available for this wallet yet.' +
            '</p>';
        detailRow.classList.add('visible');
        return;
    }

    // Solana Base58 address format (32–44 chars, no 0/O/I/l)
    const SOLANA_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

    // Tokens Created — validated addresses become Solscan links
    const tokensHtml = (function() {
        if (!Array.isArray(pf.tokensCreated) || pf.tokensCreated.length === 0) {
            return '<span>\u2014</span>';
        }
        const items = pf.tokensCreated.map(function(addr) {
            const raw = String(addr || '');
            if (SOLANA_ADDR_RE.test(raw)) {
                const safe = escapeHtml(raw);
                return '<li><a class="premium-token-link"' +
                    ` href="https://solscan.io/token/${safe}"` +
                    ' target="_blank" rel="noopener noreferrer">' +
                    safe + '</a></li>';
            }
            return `<li>${escapeHtml(raw)}</li>`;
        });
        return `<ul class="premium-token-list">${items.join('')}</ul>`;
    }());

    // Cross-Project Links — "ADDR:RISK" or plain address; risk badge from allow-list
    const crossLinksHtml = (function() {
        if (!Array.isArray(pf.crossProjectLinks) || pf.crossProjectLinks.length === 0) {
            return '<span>\u2014</span>';
        }
        const RISK_LEVELS = { HIGH: 'risk-badge-high', MEDIUM: 'risk-badge-medium', LOW: 'risk-badge-low' };
        const items = pf.crossProjectLinks.map(function(entry) {
            const parts = String(entry || '').split(':');
            const addrRaw = parts[0] || '';
            const riskKey = (parts[1] || '').toUpperCase();
            const badge = Object.prototype.hasOwnProperty.call(RISK_LEVELS, riskKey)
                ? `<span class="risk-badge ${RISK_LEVELS[riskKey]}">${riskKey}</span>`
                : '';
            if (SOLANA_ADDR_RE.test(addrRaw)) {
                const safe = escapeHtml(addrRaw);
                return '<li><a class="premium-token-link"' +
                    ` href="https://solscan.io/address/${safe}"` +
                    ' target="_blank" rel="noopener noreferrer">' +
                    safe + '</a>' + badge + '</li>';
            }
            return `<li>${escapeHtml(addrRaw)}${badge}</li>`;
        });
        return `<ul class="premium-token-list">${items.join('')}</ul>`;
    }());

    // Build the card HTML — all free-text values go through escapeHtml()
    const fields = [
        { label: 'Add Liquidity Value',    html: escapeHtml(pf.addLiquidityValue    || '\u2014') },
        { label: 'Remove Liquidity Value', html: escapeHtml(pf.removeLiquidityValue || '\u2014') },
        { label: 'Wallet Funding',         html: escapeHtml(pf.walletFunding        || '\u2014') },
        { label: 'Tokens Created',         html: tokensHtml },
        { label: 'Forensic Notes',         html: escapeHtml(pf.forensicNotes        || '\u2014') },
        { label: 'Cross-Project Links',    html: crossLinksHtml },
    ];

    const fieldsHtml = fields.map(function(f) {
        return '<div class="premium-card-field">' +
            `<span class="premium-card-label">${f.label}</span>` +
            `<div class="premium-card-value">${f.html}</div>` +
        '</div>';
    }).join('');

    card.innerHTML =
        `<div class="premium-card-header">\ud83d\udcb3 Premium Forensics \u2014 ${escapeHtml(walletAddress)}</div>` +
        `<div class="premium-card-fields">${fieldsHtml}</div>`;

    detailRow.classList.add('visible');
}

// Delegate premium button clicks — avoids per-row event listener churn
document.addEventListener('click', function(e) {
    // Unlock button
    const unlockBtn = e.target.closest('.btn-unlock-premium');
    if (unlockBtn) {
        const addr = unlockBtn.dataset.wallet || '';
        if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(addr)) {
            unlockPremiumData(addr);
        }
        return;
    }
    // Retry button (shown on payment/network error)
    const retryBtn = e.target.closest('.btn-premium-retry');
    if (retryBtn) {
        const addr = retryBtn.dataset.wallet || '';
        if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(addr)) {
            unlockPremiumData(addr);
        }
    }
});



function animateSegmentedBars() {
    const HIGH_RISK_THRESHOLD = 90;
    const SEGMENT_ANIMATION_DELAY_MS = 50;
    const TOTAL_SEGMENTS = 10;
    
    const barContainers = document.querySelectorAll('.segmented-bar-container');
    
    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting && !entry.target.dataset.animated) {
                entry.target.dataset.animated = 'true';
                
                const container = entry.target;
                const scoreValue = parseInt(container.querySelector('.segmented-bar-value')?.textContent || '0', 10);
                const segments = container.querySelectorAll('.segment');
                const isHighRisk = scoreValue > HIGH_RISK_THRESHOLD;
                
                const filledCount = Math.min(Math.ceil(scoreValue / 10), TOTAL_SEGMENTS);
                
                segments.forEach((segment, index) => {
                    if (index < filledCount) {
                        setTimeout(() => {
                            segment.classList.add('filled');
                            if (isHighRisk) {
                                segment.classList.add('high-risk');
                            }
                        }, index * SEGMENT_ANIMATION_DELAY_MS);
                    }
                });
            }
        });
    }, { threshold: 0.5 });
    
    barContainers.forEach(container => observer.observe(container));
}

// ==========================================
// FORM: SUBMIT REPORT
// ==========================================

function initReportForm() {
    const form = document.getElementById('reportForm');
    const charCounter = document.getElementById('charCounter');
    const description = document.getElementById('description');
    
    if (description && charCounter) {
        description.addEventListener('input', function() {
            const len = this.value.length;
            charCounter.textContent = `${len} / 500`;
            charCounter.classList.toggle('warning', len > 450);
        });
    }
    
    if (!form) return;
    
    form.addEventListener('submit', async function(e) {
        e.preventDefault();
        
        const submitBtn = document.getElementById('submitBtn');
        const messageDiv = document.getElementById('formMessage');
        const originalText = submitBtn.innerHTML;
        
        // Validation
        const walletAddress = document.getElementById('devWallet').value.trim();
        const base58Regex = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
        
        if (!base58Regex.test(walletAddress)) {
            showFormMessage('❌ Invalid Solana wallet address format. Must be 32-44 Base58 characters.', 'error');
            return;
        }
        
        submitBtn.disabled = true;
        submitBtn.innerHTML = '<i class="fa-solid fa-circle-notch fa-spin"></i> Submitting...';
        
        // Extract tx hash from link or raw
        const txInput = document.getElementById('txHash').value.trim();
        let txHash = txInput;
        
        if (txInput.includes('solscan.io/tx/')) {
            const match = txInput.match(/tx\/([a-zA-Z0-9]+)/);
            if (match) txHash = match[1];
        }
        
        const formData = {
            walletAddress: walletAddress,
            evidence: {
                txHash: txHash,
                description: document.getElementById('description').value.trim()
            },
            projectName: '', // Backend compatibility
            tokenAddress: document.getElementById('tokenAddress').value.trim() || undefined
        };
        
        try {
            const response = await fetch(`${API_BASE_URL}/wallets`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(formData)
            });
            
            const result = await response.json();
            
            if (result.success) {
                const caseNum = result.data.caseNumber;
                const isExisting = result.message === 'Report added to existing case';
                
                showFormMessage(
                    `✅ <strong>Report Submitted Successfully!</strong><br><br>
                     Case #${escapeHtml(String(caseNum).padStart(2, '0'))} ${isExisting ? 'updated' : 'created'}.<br>
                     ${isExisting ? 'Added to existing investigation.' : 'New investigation opened.'}<br><br>
                     <em>Will be reviewed by our analyst team within 48 hours.</em><br><br>
                     💡 <strong>Tip:</strong> Save your Case # for reference. If you need to follow up, contact us via Telegram <a href="https://t.me/suspecteddotdev" target="_blank" rel="noopener noreferrer">@suspecteddotdev</a> with your Case #.`,
                    'success'
                );
                
                form.reset();
                charCounter.textContent = '0 / 500';
                
                // Scroll to message
                messageDiv.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
                
            } else {
                throw new Error(result.message || 'Unknown error');
            }
            
        } catch (error) {
            showFormMessage(`❌ <strong>Error:</strong> ${escapeHtml(error.message)}<br>Please try again or contact support if the problem persists.`, 'error');
        } finally {
            submitBtn.disabled = false;
            submitBtn.innerHTML = originalText; // sc-ok — restores developer-authored button HTML; never assigned user input
        }
    });
}

function showFormMessage(message, type) {
    const messageDiv = document.getElementById('formMessage');
    if (!messageDiv) return;
    
    messageDiv.className = type; // 'success' or 'error'
    // WCAG 4.1.3: use role="alert" (assertive) for errors, role="status" (polite) for success.
    // The aria-live="polite" on the element handles refresh; role overrides for errors.
    messageDiv.setAttribute('role', type === 'error' ? 'alert' : 'status');
    // Allow <a> in success messages so the Telegram support link renders as a clickable link.
    // safeInnerHtml validates the href scheme and enforces rel="noopener noreferrer".
    safeInnerHtml(messageDiv, message, { allowedTags: ['strong', 'em', 'br', 'code', 'a'] });
    
    // Auto hide after 15 seconds for success
    if (type === 'success') {
        setTimeout(() => {
            messageDiv.className = '';
            messageDiv.removeAttribute('role');
            safeInnerHtml(messageDiv, '');
        }, 15000);
    }
}

// ==========================================
// NOTIFICATION SYSTEM
// ==========================================

function showNotification(message, type = 'info') {
    const existingNotif = document.querySelector('.notification-toast');
    if (existingNotif) {
        existingNotif.remove();
    }

    const rootStyles = getComputedStyle(document.documentElement);
    const colorMap = {
        'success': { 
            bg: rootStyles.getPropertyValue('--cctv-green').trim(), 
            text: '#000000' 
        },
        'error': { 
            bg: rootStyles.getPropertyValue('--alert-red').trim(), 
            text: '#ffffff' 
        },
        'info': { 
            bg: rootStyles.getPropertyValue('--warning-orange').trim(), 
            text: '#ffffff' 
        }
    };
    
    const colors = colorMap[type] || colorMap.info;

    const notification = document.createElement('div');
    notification.className = 'notification-toast';
    notification.setAttribute('role', 'status');
    notification.setAttribute('aria-live', 'polite');
    notification.style.cssText = `
        position: fixed;
        top: 90px;
        right: 20px;
        padding: 16px 24px;
        background: ${colors.bg};
        color: ${colors.text};
        border-radius: 4px;
        box-shadow: 4px 4px 0 0 rgba(0,0,0,0.3);
        z-index: 10000;
        font-family: var(--font-main);
        font-size: 0.9rem;
        font-weight: 600;
        max-width: 400px;
        animation: slideIn 0.3s ease-out;
        line-height: 1.5;
    `;
    safeInnerHtml(notification, message);

    document.body.appendChild(notification);

    setTimeout(() => {
        notification.style.animation = 'slideOut 0.3s ease-out';
        setTimeout(() => notification.remove(), 300);
    }, 5000);
}

// ==========================================
// SMOOTH SCROLL
// ==========================================

document.querySelectorAll('a[href^="#"]').forEach(anchor => {
    anchor.addEventListener('click', function (e) {
        e.preventDefault();
        const target = document.querySelector(this.getAttribute('href'));
        if (target) {
            target.scrollIntoView({ behavior: 'smooth', block: 'start' });
            
            // Close mobile menu if open
            const navLinks = document.getElementById('navLinks');
            if (navLinks && navLinks.classList.contains('active')) {
                navLinks.classList.remove('active');
            }
        }
    });
});

// ==========================================
// INITIALIZATION
// ==========================================

document.addEventListener('DOMContentLoaded', function() {
    // Theme toggles
    initThemeToggle('themeToggle');
    initThemeToggle('themeToggleMobile');
    
    // Load data with auto-refresh
    startWalletAutoRefresh();
    
    // Pause refresh when page is hidden, resume when visible
    document.addEventListener('visibilitychange', function() {
        if (document.hidden) {
            stopWalletAutoRefresh();
        } else {
            startWalletAutoRefresh();
        }
    });
    
    // Form
    initReportForm();
});

// CSS animations for notifications
const notifStyle = document.createElement('style');
notifStyle.textContent = `
    @keyframes slideIn {
        from { transform: translateX(400px); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
    }
    @keyframes slideOut {
        from { transform: translateX(0); opacity: 1; }
        to { transform: translateX(400px); opacity: 0; }
    }
`;
document.head.appendChild(notifStyle);

// ==========================================
// DEV-ONLY: CSP DIAGNOSTICS (localhost only)
// ==========================================
if (location.hostname === 'localhost') {
    // 1. Warn if no CSP meta tag is present in the document
    (function() {
        const cspMeta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
        if (!cspMeta) {
            console.warn(
                '[CSP Dev Check] \u26a0\ufe0f No Content-Security-Policy meta tag detected. ' +
                'Add a <meta http-equiv="Content-Security-Policy" \u2026> tag or serve the page ' +
                'with a Content-Security-Policy HTTP response header to protect against XSS.'
            );

            // 3. Show a non-intrusive bottom banner (dev awareness only)
            const banner = document.createElement('div');
            banner.id = 'csp-dev-banner';
            banner.style.cssText = [
                'position:fixed', 'bottom:0', 'left:0', 'right:0', 'z-index:99999',
                'background:#92400e', 'color:#fef3c7', 'font-family:monospace',
                'font-size:12px', 'padding:6px 16px', 'text-align:center',
                'pointer-events:none', 'letter-spacing:0.03em'
            ].join(';');
            banner.textContent = '\u26a0\ufe0f [DEV] No Content-Security-Policy detected \u2014 see console for details.';
            document.body.appendChild(banner);
        }
    })();

    // 2. Report CSP violations to the console
    document.addEventListener('securitypolicyviolation', function(e) {
        console.warn(
            '[CSP Dev Check] \u{1F6A8} CSP Violation:',
            '\n  Blocked URI      :', e.blockedURI,
            '\n  Violated Dir.    :', e.violatedDirective,
            '\n  Effective Dir.   :', e.effectiveDirective,
            '\n  Original Policy  :', e.originalPolicy,
            '\n  Disposition      :', e.disposition,
            '\n  Source File      :', e.sourceFile,
            '\n  Line / Column    :', e.lineNumber, '/', e.columnNumber
        );
    });
}
