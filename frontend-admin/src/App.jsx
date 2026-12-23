import React, { useState, useEffect } from 'react';
import { Upload, Palette, Monitor, Power, CheckCircle2, AlertCircle, Lock, Layout, Info, LogOut, ShieldCheck, HardDrive, Building, DollarSign, Users, Trash2, Edit, Eye, Plus, X, CreditCard, Calendar, Key, PlaySquare, MessageSquare, Check, Sun, Moon, Bell, Shield, Image, Type, Mail, PlayCircle, Clock, LifeBuoy, XCircle, CheckCircle, Send, Wifi, BarChart, Activity, ShoppingCart, Gift, Target, Database, RotateCcw, Search, RefreshCw } from 'lucide-react';
import ChatPanel from './components/ChatPanel';

const API_BASE = import.meta.env.VITE_API_BASE_URL || "/api";
const TV_URL = import.meta.env.VITE_TV_URL || "http://localhost:8080";

// --- HELPERS ---
const safeParse = (str, fallback = {}) => {
    try {
        if (!str || str === "undefined") return fallback;
        return JSON.parse(str);
    } catch (e) {
        console.error("JSON Parse Error:", e);
        return fallback;
    }
};

const getContrastColor = (hex) => {
    try {
        if (!hex) return '#ffffff';
        const r = parseInt(hex.substring(1, 3), 16);
        const g = parseInt(hex.substring(3, 5), 16);
        const b = parseInt(hex.substring(5, 7), 16);
        return ((r * 299) + (g * 587) + (b * 114)) / 1000 >= 128 ? '#000000' : '#ffffff';
    } catch { return '#ffffff'; }
};

const Tooltip = ({ text, children }) => (
    <div className="premium-tooltip">
        {children || <Info size={14} className="info-icon" style={{ opacity: 0.5 }} />}
        <span className="tooltip-text">{text}</span>
    </div>
);

const FieldHelp = ({ text }) => {
    const [open, setOpen] = useState(false);
    return (
        <span style={{ position: 'relative', display: 'inline-flex', alignItems: 'center', marginLeft: '0.35rem', verticalAlign: 'middle' }}>
            <button
                type="button"
                onClick={(e) => { e.preventDefault(); e.stopPropagation(); setOpen(o => !o); }}
                onMouseEnter={() => setOpen(true)}
                onMouseLeave={() => setOpen(false)}
                aria-label="Ayuda del campo"
                style={{
                    background: 'rgba(59, 130, 246, 0.18)',
                    color: '#93c5fd',
                    border: '1px solid rgba(59, 130, 246, 0.35)',
                    borderRadius: '999px',
                    width: '17px',
                    height: '17px',
                    fontSize: '11px',
                    fontWeight: 700,
                    lineHeight: '15px',
                    cursor: 'pointer',
                    padding: 0,
                    display: 'inline-flex',
                    alignItems: 'center',
                    justifyContent: 'center'
                }}
            >?</button>
            {open && (
                <span style={{
                    position: 'absolute',
                    bottom: 'calc(100% + 6px)',
                    left: '50%',
                    transform: 'translateX(-50%)',
                    width: '240px',
                    background: '#0f172a',
                    color: '#f8fafc',
                    border: '1px solid rgba(148, 163, 184, 0.35)',
                    borderRadius: '8px',
                    padding: '0.55rem 0.7rem',
                    fontSize: '0.74rem',
                    fontWeight: 400,
                    lineHeight: 1.35,
                    boxShadow: '0 10px 25px rgba(0,0,0,0.45)',
                    zIndex: 9999,
                    pointerEvents: 'none',
                    textTransform: 'none'
                }}>
                    {text}
                </span>
            )}
        </span>
    );
};

const SectionGuide = ({ title, text }) => (
    <div style={{
        display: 'flex',
        alignItems: 'flex-start',
        gap: '0.6rem',
        padding: '0.75rem 0.9rem',
        borderRadius: '10px',
        background: 'rgba(59, 130, 246, 0.1)',
        border: '1px solid rgba(59, 130, 246, 0.28)',
        fontSize: '0.78rem',
        lineHeight: 1.4,
        color: '#dbeafe'
    }}>
        <Info size={16} style={{ flexShrink: 0, marginTop: '2px', color: '#60a5fa' }} />
        <div>
            {title && <strong style={{ display: 'block', marginBottom: '0.15rem', color: '#ffffff' }}>{title}</strong>}
            <span style={{ opacity: 0.9 }}>{text}</span>
        </div>
    </div>
);

const Modal = ({ isOpen, onClose, title, children }) => {
    if (!isOpen) return null;
    return (
        <div className="modal-overlay" onClick={onClose}>
            <div className="modal-content glass-card" onClick={(e) => e.stopPropagation()} style={{ border: '1px solid rgba(255,255,255,0.1)', backdropFilter: 'blur(16px)' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
                    <h2 style={{ fontSize: '1.3rem', fontWeight: 'bold', color: 'var(--primary-color)' }}>{title}</h2>
                    <button onClick={onClose} className="btn" style={{ padding: '0.5rem' }}><X size={20} /></button>
                </div>
                {children}
            </div>
        </div>
    );
};

// Global Tooltip Styles
const GlobalStyles = () => (
    <style>{`
        .premium-tooltip {
            position: relative;
            display: inline-block;
        }
        .premium-tooltip .tooltip-text {
            visibility: hidden;
            width: 180px;
            background-color: rgba(15, 23, 42, 0.95);
            color: #fff;
            text-align: center;
            border-radius: 8px;
            padding: 8px 12px;
            position: absolute;
            z-index: 1000;
            bottom: 125%;
            left: 50%;
            margin-left: -90px;
            opacity: 0;
            transition: opacity 0.3s, visibility 0.3s, transform 0.3s;
            transform: translateY(10px);
            font-size: 0.75rem;
            line-height: 1.4;
            border: 1px solid rgba(255, 255, 255, 0.1);
            backdrop-filter: blur(12px);
            box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.5);
            pointer-events: none;
        }
        .premium-tooltip:hover .tooltip-text {
            visibility: visible;
            opacity: 1;
            transform: translateY(0);
        }
        .premium-tooltip .tooltip-text::after {
            content: "";
            position: absolute;
            top: 100%;
            left: 50%;
            margin-left: -5px;
            border-width: 5px;
            border-style: solid;
            border-color: rgba(15, 23, 42, 0.95) transparent transparent transparent;
        }

        /* Sidebar Layout - New Admin UI */
        .admin-dashboard-layout {
            display: flex;
            min-height: 100vh;
            background: var(--bg-app);
            color: var(--text-main);
        }
        .admin-sidebar {
            width: 280px;
            background: var(--card-bg);
            border-right: 1px solid var(--border-color);
            display: flex;
            flex-direction: column;
            position: sticky;
            top: 0;
            height: 100vh;
            z-index: 100;
            transition: all 0.3s;
        }
        .sidebar-header-custom {
            padding: 2rem 1.5rem;
            border-bottom: 1px solid var(--border-color);
            display: flex;
            flex-direction: column;
            align-items: center;
            text-align: center;
            gap: 1rem;
        }
        .sidebar-content-custom {
            flex: 1;
            overflow-y: auto;
            padding: 1rem 0;
        }
        .sidebar-group-custom {
            margin-bottom: 1.2rem;
        }
        .sidebar-group-title-custom {
            padding: 0 1.5rem;
            font-size: 0.65rem;
            font-weight: 800;
            color: var(--primary-color);
            text-transform: uppercase;
            letter-spacing: 0.08rem;
            margin-bottom: 0.6rem;
            opacity: 0.7;
        }
        .sidebar-item-custom {
            display: flex;
            align-items: center;
            gap: 1rem;
            padding: 0.8rem 1.5rem;
            color: var(--text-main);
            text-decoration: none;
            cursor: pointer;
            transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1);
            border-left: 4px solid transparent;
            font-size: 0.92rem;
            background: none;
            border: none;
            width: 100%;
            text-align: left;
            opacity: 0.85;
        }
        .sidebar-item-custom:hover {
            background: rgba(255,255,255,0.03);
            color: var(--primary-color);
            opacity: 1;
            padding-left: 1.7rem;
        }
        .sidebar-item-custom.active {
            background: rgba(var(--primary-rgb, 107, 70, 193), 0.1);
            color: var(--primary-color);
            border-left-color: var(--primary-color);
            font-weight: 600;
            opacity: 1;
        }
        .sidebar-badge-custom {
            background: #f43f5e;
            color: white;
            padding: 1px 6px;
            border-radius: 10px;
            font-size: 0.7rem;
            font-weight: bold;
        }
        .sidebar-footer-custom {
            padding: 1rem;
            border-top: 1px solid var(--border-color);
            display: flex;
            flex-direction: column;
            gap: 0.5rem;
        }
        .admin-main-content {
            flex: 1;
            padding: 2rem;
            max-width: 1400px;
            margin: 0 auto;
            width: 100%;
        }
        @media (max-width: 1024px) {
            .admin-sidebar { width: 80px; }
            .sidebar-group-title-custom, .sidebar-item-custom span { display: none; }
            .sidebar-item-custom { justify-content: center; padding: 1rem; }
        }
        /* Calendar Styles */
        .calendar-container {
            background: rgba(255,255,255,0.03);
            border-radius: 16px;
            padding: 1.5rem;
            border: 1px solid rgba(255,255,255,0.05);
        }
        .calendar-grid {
            display: grid;
            grid-template-columns: repeat(7, 1fr);
            gap: 2px;
            background: rgba(255,255,255,0.1);
            border: 1px solid rgba(255,255,255,0.1);
            border-radius: 8px;
            overflow: hidden;
        }
        .calendar-day-header {
            background: var(--card-bg);
            padding: 0.8rem;
            text-align: center;
            font-size: 0.7rem;
            font-weight: bold;
            text-transform: uppercase;
            color: var(--primary-color);
        }
        .calendar-day {
            background: var(--card-bg);
            min-height: 100px;
            padding: 0.5rem;
            transition: all 0.2s;
            cursor: pointer;
            position: relative;
        }
        .calendar-day:hover {
            background: rgba(255,255,255,0.05);
        }
        .calendar-day.other-month {
            opacity: 0.3;
        }
        .calendar-day.today {
            border: 1px solid var(--primary-color);
        }
        .calendar-date-number {
            font-size: 0.8rem;
            font-weight: bold;
            margin-bottom: 0.3rem;
        }
        .calendar-event {
            font-size: 0.65rem;
            padding: 2px 6px;
            border-radius: 4px;
            margin-bottom: 2px;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .event-holiday { background: rgba(239, 68, 68, 0.2); color: #ef4444; border: 1px solid rgba(239, 68, 68, 0.3); }
        .event-promo { background: rgba(16, 185, 129, 0.2); color: #10b981; border: 1px solid rgba(16, 185, 129, 0.3); }
        .event-activity { background: rgba(107, 70, 193, 0.2); color: #9f7aea; border: 1px solid rgba(107, 70, 193, 0.3); }
        /* Toggle Switch */
        .toggle-switch {
            position: relative;
            display: inline-block;
            width: 36px;
            height: 20px;
        }
        .toggle-switch input { opacity: 0; width: 0; height: 0; }
        .slider {
            position: absolute;
            cursor: pointer;
            top: 0; left: 0; right: 0; bottom: 0;
            background-color: rgba(255,255,255,0.1);
            transition: .4s;
            border-radius: 34px;
        }
        .slider:before {
            position: absolute;
            content: "";
            height: 14px;
            width: 14px;
            left: 3px;
            bottom: 3px;
            background-color: white;
            transition: .4s;
            border-radius: 50%;
        }
        input:checked + .slider { background-color: var(--primary-color); }
        input:checked + .slider:before { transform: translateX(16px); }
    `}</style>
);


// Helper for Drive Images
const transformDriveImgUrl = (url) => {
    if (!url) return "";
    try {
        if (url.includes("drive.google.com") || url.includes("docs.google.com")) {
            const idMatch = url.match(/(?:\/d\/|id=|open\?id=)([-\w]{15,})/) || url.match(/([-\w]{25,})/);
            if (idMatch && idMatch[1]) {
                const id = idMatch[1];
                return `https://lh3.googleusercontent.com/d/${id}=w1000?authuser=0`;
            }
        }
    } catch (e) { console.error("URL transform error", e); }
    return url;
}; // End Helper

function App() {
    const [token, setToken] = useState(localStorage.getItem('token'));
    const [view, setView] = useState('login'); // login, superadmin, client, operator
    const [userRole, setUserRole] = useState(localStorage.getItem('user_role') || '');
    const [userPermissions, setUserPermissions] = useState(safeParse(localStorage.getItem('user_permissions'), {}));
    const [adminTab, setAdminTab] = useState('companies'); // companies, users, devices, payments, global_ad, stats
    const [clientTab, setClientTab] = useState('profile'); // profile, management, appearance, sidebar_tab, bottombar_tab, videos
    const [barSubTab, setBarSubTab] = useState('sidebar'); // sidebar, bottom
    const [theme, setTheme] = useState(localStorage.getItem('theme') || 'dark');
    const [company, setCompany] = useState(null);
    const [companies, setCompanies] = useState([]);
    const [payments, setPayments] = useState([]);
    const [users, setUsers] = useState([]);
    const [allDevices, setAllDevices] = useState([]);
    const [devices, setDevices] = useState([]);
    const [bcvRate, setBcvRate] = useState(0);
    const [stats, setStats] = useState(null);
    const [loading, setLoading] = useState(false);
    const [credentials, setCredentials] = useState({ username: '', password: '' });
    const userObj = safeParse(localStorage.getItem('user'), {});
    const isAdmin = userObj?.is_admin || userObj?.role === 'admin_master';
    const isMaster = userObj?.role === 'admin_master';

    // Modal states
    const [showCompanyModal, setShowCompanyModal] = useState(false);
    const [showPaymentModal, setShowPaymentModal] = useState(false);
    const [showDetailsModal, setShowDetailsModal] = useState(false);
    const [codeModalData, setCodeModalData] = useState(null); // Nuevo estado para el modal de código
    const [selectedCompany, setSelectedCompany] = useState(null);
    const [companyDevices, setCompanyDevices] = useState([]);
    const [detailsPayments, setDetailsPayments] = useState([]);

    // New Modals State (to replace native confirms/alerts)
    const [confirmModalData, setConfirmModalData] = useState(null); // { title, message, onConfirm, confirmText, cancelText, type: 'danger'|'info' }
    const [alertModalData, setAlertModalData] = useState(null); // { title, message, type: 'success'|'error'|'info' }

    // Admin Impersonation State
    const [impersonatingCompanyId, setImpersonatingCompanyId] = useState(null);

    // Local State for Client Editor (Explicit Save)
    const [localCompany, setLocalCompany] = useState(null);
    const [unsavedChanges, setUnsavedChanges] = useState(false);
    const [showCompanyForm, setShowCompanyForm] = useState(false);
    const [showAdminPassModal, setShowAdminPassModal] = useState(false);
    const [showUserModal, setShowUserModal] = useState(false);
    const [editingUser, setEditingUser] = useState(null);

    // Helper to send data to preview iframe
    const sendToPreview = (data) => {
        const iframe = document.getElementById('preview-frame');
        if (iframe && iframe.contentWindow) {
            iframe.contentWindow.postMessage({
                type: 'PREVIEW_UPDATE',
                payload: { ...data, bcv_rate: bcvRate }
            }, '*');
        }
    };

    // Real-time Preview Sync Hook
    useEffect(() => {
        if (localCompany) {
            sendToPreview(localCompany);
        }
    }, [localCompany, bcvRate]);

    // BCV Sync
    useEffect(() => {
        const fetchBCV = async () => {
            try {
                const res = await fetch(`${API_BASE}/finance/bcv`);
                const data = await res.json();
                const rate = data.rate !== undefined ? data.rate : data.usd_to_ves;
                if (rate) setBcvRate(rate);
            } catch (err) { console.error("BCV Error:", err); }
        };
        fetchBCV();
    }, []);

    // Email Modal State
    const [showEmailModal, setShowEmailModal] = useState(false);
    const [emailData, setEmailData] = useState({ company: null, template_id: '', subject: '', body: '' });
    const [emailSending, setEmailSending] = useState(false);
    const [emailTemplates, setEmailTemplates] = useState([]);

    const handleOpenEmailModal = async (company) => {
        setEmailData({ company, template_id: '', subject: '', body: '' });
        setShowEmailModal(true);
        try {
            const r = await fetch(`${API_BASE}/admin/crm/templates`, { headers: { 'Authorization': `Bearer ${token}` } });
            const d = await r.json();
            setEmailTemplates(Array.isArray(d) ? d : []);
        } catch (e) { console.error(e); }
    };

    const handleSendEmail = async () => {
        if (!emailData.company || !emailData.subject || !emailData.body) return;
        setEmailSending(true);
        try {
            const r = await fetch(`${API_BASE}/admin/crm/send-email-company/${emailData.company.id}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({
                    template_id: emailData.template_id || null,
                    subject: emailData.subject,
                    body: emailData.body
                })
            });
            if (r.ok) {
                alert('✅ Email enviado exitosamente');
                setShowEmailModal(false);
            } else {
                alert('❌ Error al enviar email');
            }
        } catch (e) { alert('❌ Error de conexión'); }
        setEmailSending(false);
    };
    const [ytReady, setYtReady] = useState(false);

    // Remember Me & Password Recovery
    const [rememberMe, setRememberMe] = useState(false);
    const [showForgotPassword, setShowForgotPassword] = useState(false);
    const [showChangePassword, setShowChangePassword] = useState(false);
    const [recoveryEmail, setRecoveryEmail] = useState('');
    const [passwordChange, setPasswordChange] = useState({ old: '', new: '', confirm: '' });

    // Device Management State
    const [editingDevice, setEditingDevice] = useState(null);
    const [renameDeviceName, setRenameDeviceName] = useState('');
    const [supportUnreadCount, setSupportUnreadCount] = useState(0);

    useEffect(() => {
        document.documentElement.setAttribute('data-theme', theme);
        localStorage.setItem('theme', theme);
    }, [theme]);

    // Force logout when accessed with ?logout=true parameter (security feature from landing page)
    useEffect(() => {
        const params = new URLSearchParams(window.location.search);
        if (params.get('logout') === 'true') {
            localStorage.clear();
            setToken(null);
            setView('login');
            setCompany(null);
            setLocalCompany(null);
            setUserRole('');
            setUserPermissions({});
            // Remove parameter from URL without reload
            window.history.replaceState({}, document.title, window.location.pathname);
        }
    }, []);

    const handleLogout = () => {
        const currentToken = localStorage.getItem('token');
        if (currentToken) {
            fetch(`${API_BASE}/auth/logout`, {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${currentToken}` }
            }).catch(() => {});
        }
        ['token', 'user', 'user_role', 'user_permissions', 'remembered_password'].forEach(k => localStorage.removeItem(k));
        setToken(null);
        setView('login');
        setCompany(null);
        setLocalCompany(null);
        setUserRole('');
        setUserPermissions({});
    };

    const handleLogin = async (e) => {
        e.preventDefault();
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/login/token`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: new URLSearchParams({ username: credentials.username, password: credentials.password })
            });

            const data = await res.json();
            if (res.ok) {
                // Solo recordar el usuario (nunca guardar contraseñas en localStorage)
                localStorage.removeItem('remembered_password');
                if (rememberMe) {
                    localStorage.setItem('remembered_username', credentials.username);
                } else {
                    localStorage.removeItem('remembered_username');
                }

                localStorage.setItem('token', data.access_token);
                localStorage.setItem('user', JSON.stringify(data.user));
                localStorage.setItem('user_role', data.user.role);
                localStorage.setItem('user_permissions', JSON.stringify(data.user.permissions || {}));

                setToken(data.access_token);
                setUserRole(data.user.role);
                setUserPermissions(data.user.permissions || {});

                // Check if must change password
                if (data.user.must_change_password) {
                    setShowChangePassword(true);
                }

                let targetView = 'client';
                if (data.user.role === 'admin_master') targetView = 'superadmin';
                else if (data.user.role === 'operador_empresa') targetView = 'operator';
                else if (data.user.role === 'admin_empresa') targetView = 'client';

                setView(targetView);
                fetchInitialData(targetView);
            } else {
                setAlertModalData({ title: "Error", message: data.detail || "Error al iniciar sesión", type: "error" });
            }
        } catch (err) {
            setAlertModalData({ title: "Error", message: "Error de conexión", type: "error" });
        } finally {
            setLoading(false);
        }
    };

    const toggleTheme = () => setTheme(prev => prev === 'dark' ? 'light' : 'dark');

    // Auto-logout on inactivity (10 minutes)
    useEffect(() => {
        if (view === 'login') return;

        let inactivityTimer;
        const INACTIVITY_TIMEOUT = 600000; // 10 minutes

        const resetTimer = () => {
            clearTimeout(inactivityTimer);
            inactivityTimer = setTimeout(() => {
                handleLogout();
            }, INACTIVITY_TIMEOUT);
        };

        // Activity events
        const events = ['mousedown', 'keydown', 'scroll', 'touchstart', 'mousemove'];
        events.forEach(e => window.addEventListener(e, resetTimer));
        resetTimer();

        return () => {
            clearTimeout(inactivityTimer);
            events.forEach(e => window.removeEventListener(e, resetTimer));
        };
    }, [view]);

    // Load remembered username only (purge any legacy remembered_password)
    useEffect(() => {
        localStorage.removeItem('remembered_password');
        const savedUsername = localStorage.getItem('remembered_username');
        if (savedUsername) {
            setCredentials(prev => ({ ...prev, username: savedUsername }));
            setRememberMe(true);
        }
    }, []);

    useEffect(() => {
        if (!window.YT) {
            const tag = document.createElement('script');
            tag.src = "https://www.youtube.com/iframe_api";
            const firstScriptTag = document.getElementsByTagName('script')[0];
            firstScriptTag.parentNode.insertBefore(tag, firstScriptTag);
            window.onYouTubeIframeAPIReady = () => setYtReady(true);
        } else {
            setYtReady(true);
        }
    }, []);

    useEffect(() => {
        fetch(`${API_BASE}/finance/bcv`)
            .then(res => res.json())
            .then(data => {
                const rate = data.rate !== undefined ? data.rate : data.usd_to_ves;
                if (rate) setBcvRate(rate);
            })
            .catch(err => console.error("BCV Error:", err));
    }, []);

    useEffect(() => {
        if (!token) return;
        const fetchUnread = async () => {
            try {
                const res = await fetch(`${API_BASE}/support/unread-count`, {
                    headers: { 'Authorization': `Bearer ${token}` }
                });
                if (res.ok) {
                    const data = await res.json();
                    setSupportUnreadCount(data.count || 0);
                }
            } catch (e) {
                console.error("Error fetching unread count", e);
            }
        };

        fetchUnread();
        const interval = setInterval(fetchUnread, 60000); // 1 min pulse
        return () => clearInterval(interval);
    }, [token]);

    const fetchInitialData = async (roleOverride = null) => {
        if (!token) return;
        setLoading(true);
        const role = roleOverride || (view === 'login' ? (JSON.parse(localStorage.getItem('user') || '{}')?.is_admin ? 'superadmin' : 'client') : view);

        try {
            const headers = { 'Authorization': `Bearer ${token}` };

            if (role === 'superadmin') {
                // El control maestro ahora vive 100% en Odoo ERP
                setLoading(false);
                return;
            } else if (role === 'client' || role === 'operator') {
                const storedUser = JSON.parse(localStorage.getItem('user') || '{}');
                const targetId = impersonatingCompanyId || storedUser.company_id;

                if (!targetId) {
                    setLoading(false);
                    return;
                }

                const res = await fetch(`${API_BASE}/companies/${targetId}`, { headers });
                if (res.status === 401) {
                    handleLogout();
                    return;
                }
                const data = await res.json();
                setCompany(data);
                setLocalCompany(data);
                setUnsavedChanges(false);

                // Fetch devices
                const devRes = await fetch(`${API_BASE}/admin/companies/${targetId}/devices`, { headers });
                if (devRes.ok) {
                    const devData = await devRes.json();
                    setCompanyDevices(Array.isArray(devData) ? devData : []);
                }

                // Fetch users for this company (solo admin_empresa)
                if (role === 'client' && storedUser.role === 'admin_empresa') {
                    const usersRes = await fetch(`${API_BASE}/admin/users/`, { headers });
                    if (usersRes.ok) {
                        const usersData = await usersRes.json();
                        setUsers(Array.isArray(usersData) ? usersData : []);
                    }
                }
            }
        } catch (err) {
            console.error("Fetch Error:", err);
            setAlertModalData({ title: "Error de conexión", message: "No se pudo conectar con el servidor. Verifica tu conexión e intenta de nuevo.", type: "error" });
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        if (token) {
            const storedUser = safeParse(localStorage.getItem('user'), {});
            const role = localStorage.getItem('user_role');

            if (!role || !storedUser) {
                console.warn("Incomplete session detected. Clearing storage.");
                handleLogout();
                return;
            }

            let targetView = 'login';
            if (role === 'admin_master') {
                targetView = 'superadmin';
            } else if (role === 'admin_empresa' || role === 'user_basic') {
                targetView = 'client';
            } else if (role === 'operador_empresa') {
                targetView = 'operator';
            } else {
                localStorage.clear();
            }

            setView(targetView);
            fetchInitialData(targetView);
        } else {
            setView('login');
        }
    }, [token]);

    // Silent Refresh for Devices (Polling)
    const refreshDevices = async () => {
        if (!token) return;
        const role = view === 'login' ? (JSON.parse(localStorage.getItem('user') || '{}')?.is_admin ? 'superadmin' : 'client') : view;
        const headers = { 'Authorization': `Bearer ${token}` };

        try {
            if (role === 'superadmin') {
                const devicesRes = await fetch(`${API_BASE}/admin/devices/`, { headers });
                const devicesData = await devicesRes.json();
                if (Array.isArray(devicesData)) setAllDevices(devicesData);
            } else if (role === 'client') {
                const storedUser = JSON.parse(localStorage.getItem('user') || '{}');
                const targetId = impersonatingCompanyId || storedUser.company_id;
                if (targetId) {
                    const devRes = await fetch(`${API_BASE}/admin/companies/${targetId}/devices`, { headers });
                    const devData = await devRes.json();
                    setCompanyDevices(Array.isArray(devData) ? devData : []);
                }
            }
        } catch (err) {
            console.error("Silent Refresh Error:", err);
        }
    };

    useEffect(() => {
        if (!token) return;
        const intervalId = setInterval(refreshDevices, 10000); // Poll every 10s
        return () => clearInterval(intervalId);
    }, [token, view, impersonatingCompanyId]);


    const deleteDevice = async (uuid, force = false) => {
        if (!force) {
            setConfirmModalData({
                title: "Eliminar Dispositivo",
                message: "¿Seguro que deseas eliminar este dispositivo? Esta acción no se puede deshacer.",
                confirmText: "Eliminar",
                type: "danger",
                onConfirm: () => deleteDevice(uuid, true)
            });
            return;
        }

        try {
            const res = await fetch(`${API_BASE}/admin/devices/${uuid}`, {
                method: 'DELETE',
                headers: { 'Authorization': `Bearer ${token}` }
            });

            if (res.ok) {
                setAllDevices(allDevices.filter(d => d.uuid !== uuid));
                await fetchInitialData();
                setAlertModalData({ title: "Éxito", message: "Dispositivo eliminado", type: "success" });
            } else {
                const data = await res.json();
                throw new Error(data.detail || "Error al eliminar");
            }
        } catch (err) {
            console.error('deleteDevice error:', err);
            setAlertModalData({ title: "Error", message: err.message, type: "error" });
        }
    };

    const toggleDeviceStatus = async (device, force = false) => {
        if (!force && device.is_active) {
            setConfirmModalData({
                title: "Suspender Pantalla",
                message: "¿Desea suspender esta pantalla? Dejará de mostrar contenido.",
                confirmText: "Suspender",
                type: "danger",
                onConfirm: () => toggleDeviceStatus(device, true)
            });
            return;
        }

        try {
            const newStatus = !device.is_active;
            const res = await fetch(`${API_BASE}/admin/devices/${device.uuid}/status?is_active=${newStatus}`, {
                method: 'PATCH',
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (res.ok) {
                await fetchInitialData();
            } else {
                const data = await res.json();
                setAlertModalData({ title: "Error", message: data.detail || "Error al cambiar estado", type: "error" });
            }
        } catch (e) {
            setAlertModalData({ title: "Error", message: "Error al cambiar estado: " + e.message, type: "error" });
        }
    };

    const deletePayment = async (id, force = false) => {
        if (!force) {
            setConfirmModalData({
                title: "Eliminar Pago",
                message: "¿Seguro que deseas eliminar este registro de pago?",
                confirmText: "Eliminar",
                type: "danger",
                onConfirm: () => deletePayment(id, true)
            });
            return;
        }

        try {
            const res = await fetch(`${API_BASE}/admin/payments/${id}`, {
                method: 'DELETE',
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (res.ok) {
                setPayments(payments.filter(p => p.id !== id));
                setAlertModalData({ title: "Éxito", message: "Pago eliminado", type: "success" });
            }
        } catch (err) { console.error(err); }
    };

    const handleRenameClick = (device) => {
        setEditingDevice(device);
        setRenameDeviceName(device.name);
    };

    const handleRenameSubmit = async () => {
        if (!editingDevice || !renameDeviceName.trim()) return;
        try {
            const res = await fetch(`${API_BASE}/devices/${editingDevice.uuid}/rename`, {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ name: renameDeviceName })
            });
            if (!res.ok) throw new Error("Error al renombrar");

            // Update local state
            const updateState = (list) => list.map(d => d.uuid === editingDevice.uuid ? { ...d, name: renameDeviceName } : d);
            setAllDevices(updateState(allDevices));
            if (companyDevices.length > 0) setCompanyDevices(updateState(companyDevices));

            setEditingDevice(null);
            setAlertModalData({ title: "Éxito", message: "Dispositivo renombrado", type: "success" });
        } catch (e) {
            setAlertModalData({ title: "Error", message: e.message, type: "error" });
        }
    };

    const unlinkAllDevices = async (targetCompanyId) => {
        setConfirmModalData({
            title: "Desvincular TODAS las Pantallas",
            message: "⚠️ ¿ESTÁ SEGURO? Esta acción eliminará y desvinculará TODAS las pantallas de esta empresa. Tendrán que ser registradas nuevamente. Esta acción es irreversible.",
            confirmText: "DESVINCULAR TODO",
            type: "danger",
            onConfirm: async () => {
                try {
                    const res = await fetch(`${API_BASE}/admin/companies/${targetCompanyId}/devices`, {
                        method: 'DELETE',
                        headers: { 'Authorization': `Bearer ${token}` }
                    });
                    if (!res.ok) throw new Error("Error al desvincular");

                    if (view === 'superadmin') {
                        setAllDevices(allDevices.filter(d => d.company_id !== targetCompanyId));
                        fetchInitialData();
                    } else {
                        setCompanyDevices([]);
                        // Update local company capacity if needed
                        if (localCompany) setLocalCompany({ ...localCompany, active_screens: 0 });
                        await fetchInitialData();
                    }
                    setAlertModalData({ title: "Éxito", message: "Todas las pantallas han sido desvinculadas.", type: "success" });
                } catch (e) {
                    setAlertModalData({ title: "Error", message: e.message, type: "error" });
                }
            }
        });
    };


    const saveAllChanges = async () => {
        setLoading(true);
        try {
            const headers = { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` };
            const storedUser = JSON.parse(localStorage.getItem('user') || '{}');
            const targetId = impersonatingCompanyId || storedUser.company_id || localCompany?.id;

            if (!targetId) throw new Error("No company ID found");

            // Campos editables permitidos para cliente (nunca enviar plan, max_screens, valid_until)
            const pf = localCompany?.plan_features || {};
            const baseFields = [
                'layout_type', 'primary_color', 'secondary_color', 'accent_color',
                'logo_url', 'filler_keywords', 'google_drive_link', 'video_source',
                'pause_duration', 'ad_frequency', 'whatsapp', 'instagram',
                'facebook', 'tiktok', 'sidebar_header_type', 'sidebar_header_value'
            ];
            if (pf.allow_sidebar !== false) baseFields.push('sidebar_content');
            if (pf.allow_bottom_bar !== false) baseFields.push('bottom_bar_content');
            if (pf.allow_video_playlist !== false) baseFields.push('video_playlist');
            if (pf.allow_priority_content !== false) baseFields.push('priority_content_url');
            if (pf.allow_custom_branding !== false) baseFields.push('design_settings');

            const profileFields = ['name', 'rif', 'address', 'phone', 'contact_person', 'email'];
            const payload = {};
            const sourceInfo = JSON.parse(JSON.stringify(localCompany));

            baseFields.forEach(f => {
                if (sourceInfo[f] !== undefined) {
                    payload[f] = sourceInfo[f];
                }
            });
            // Solo incluir campos de perfil si realmente cambiaron y la edición de perfil está habilitada
            if (localCompany?.can_edit_profile) {
                profileFields.forEach(f => {
                    if (sourceInfo[f] !== undefined && (sourceInfo[f] || '') !== (company?.[f] || '')) {
                        payload[f] = sourceInfo[f];
                    }
                });
            }

            // Ensure JSON objects are objects, not strings
            ['sidebar_content', 'bottom_bar_content', 'design_settings', 'video_playlist'].forEach(field => {
                if (payload[field] && typeof payload[field] === 'string') {
                    try { payload[field] = JSON.parse(payload[field]); } catch (e) {
                        // If parse fails, assume it's a string that should be an empty object/array
                        if (field === 'video_playlist') payload[field] = [];
                        else payload[field] = {};
                    }
                }
            });

            console.log("Saving Payload:", payload);

            const res = await fetch(`${API_BASE}/companies/${targetId}`, {
                method: 'PATCH',
                headers,
                body: JSON.stringify(payload),
            });

            const data = await res.json();

            if (!res.ok) {
                console.error("Save failed:", data);
                throw new Error(data.detail || "Error al guardar cambios");
            }

            // Update local state with returned verified data
            setCompany(data);
            setLocalCompany(data);
            setUnsavedChanges(false);
            setAlertModalData({
                title: "Guardado Exitoso",
                message: "Los cambios han sido guardados y las pantallas se actualizarán en breve.",
                type: "success"
            });

        } catch (e) {
            console.error(e);
            setAlertModalData({
                title: "Error al Guardar",
                message: `No se pudieron guardar los cambios: ${e.message}`,
                type: "error"
            });
        } finally {
            setLoading(false);
        }
    };


    const handleLocalChange = (updates) => {
        setLocalCompany(prev => {
            const newState = { ...prev };
            for (const key in updates) {
                if (typeof updates[key] === 'object' && updates[key] !== null && !Array.isArray(updates[key])) {
                    // Handle case where previous value is a JSON string (common in DB)
                    let prevObj = newState[key];
                    if (typeof prevObj === 'string') {
                        try { prevObj = JSON.parse(prevObj); }
                        catch { prevObj = {}; }
                    }
                    newState[key] = { ...(prevObj || {}), ...updates[key] };
                } else {
                    newState[key] = updates[key];
                }
            }
            return newState;
        });
        setUnsavedChanges(true);
    };

    const handleImpersonate = async (targetCompany) => {
        setLoading(true);
        try {
            const headers = { 'Authorization': `Bearer ${token}` };
            const res = await fetch(`${API_BASE}/companies/${targetCompany.id}`, { headers });
            const fullComp = await res.json();
            setImpersonatingCompanyId(targetCompany.id);
            setCompany(fullComp);
            setLocalCompany(fullComp);
            const devRes = await fetch(`${API_BASE}/admin/companies/${targetCompany.id}/devices`, { headers });
            if (devRes.ok) {
                const devData = await devRes.json();
                setCompanyDevices(Array.isArray(devData) ? devData : []);
            }
            setView('client');
        } catch (err) {
            console.error("Impersonation error", err);
            alert("Error al cargar datos de empresa");
        } finally {
            setLoading(false);
        }
    };

    const handleEditCompany = async (targetCompany) => {
        if (!targetCompany || !targetCompany.id) {
            setSelectedCompany(null);
            setCompanyDevices([]);
            setShowCompanyForm(true);
            return;
        }
        setLoading(true);
        try {
            const headers = { 'Authorization': `Bearer ${token}` };
            const res = await fetch(`${API_BASE}/companies/${targetCompany.id}`, { headers });
            const fullComp = await res.json();
            setSelectedCompany(fullComp);
            const devRes = await fetch(`${API_BASE}/admin/companies/${targetCompany.id}/devices`, { headers });
            if (devRes.ok) {
                const devData = await devRes.json();
                setCompanyDevices(Array.isArray(devData) ? devData : []);
            } else {
                setCompanyDevices([]);
            }
            setShowCompanyForm(true);
        } catch (err) {
            console.error("Company load error", err);
            setAlertModalData({ title: "Error", message: "No se pudo cargar la empresa: " + err.message, type: "error" });
        } finally {
            setLoading(false);
        }
    };

    const exitImpersonation = () => {
        setImpersonatingCompanyId(null);
        setView('superadmin');
        fetchInitialData();
    };

    const toggleStatus = async (id) => {
        try {
            const headers = { 'Authorization': `Bearer ${token}` };
            await fetch(`${API_BASE}/companies/${id}/toggle`, { method: 'POST', headers });
            fetchInitialData();
        } catch (err) {
            alert("Error al cambiar estado");
        }
    };

    const handlePingTV = async (deviceUuid) => {
        try {
            const res = await fetch(`${API_BASE}/diag/ping?uuid=${deviceUuid}`, {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (res.ok) {
                setAlertModalData({ title: "Ping Enviado", message: "La pantalla recibirá la señal de identificación en unos segundos.", type: "success" });
            } else {
                alert("Error al enviar ping");
            }
        } catch (e) {
            console.error("Ping Error", e);
        }
    };

    const deleteCompany = async (id, force = false) => {
        if (!force) {
            setConfirmModalData({
                title: "Eliminar Empresa",
                message: "¿Está seguro de eliminar esta empresa? Se perderán todos sus datos y dispositivos.",
                confirmText: "Eliminar",
                type: "danger",
                onConfirm: () => deleteCompany(id, true)
            });
            return;
        }
        try {
            const res = await fetch(`${API_BASE}/admin/companies/${id}`, {
                method: 'DELETE',
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (!res.ok) throw new Error("Error al eliminar");
            setCompanies(companies.filter(c => c.id !== id));
            setAlertModalData({ title: "Éxito", message: "Empresa eliminada", type: "success" });
        } catch (err) { setAlertModalData({ title: "Error", message: err.message, type: "error" }); }
    };

    const toggleCompanyStatus = async (company, force = false) => {
        if (!force) {
            const isSuspending = company.is_active;
            setConfirmModalData({
                title: isSuspending ? "Suspender Empresa" : "Reactivar Empresa",
                message: isSuspending
                    ? `¿Seguro que desea suspender a ${company.name}? Todas sus pantallas dejarán de transmitir inmediatamente.`
                    : `¿Desea reactivar el servicio para ${company.name}?`,
                confirmText: isSuspending ? "Suspender" : "Activar",
                type: isSuspending ? "danger" : "primary",
                onConfirm: () => toggleCompanyStatus(company, true)
            });
            return;
        }

        try {
            const res = await fetch(`${API_BASE}/companies/${company.id}/toggle`, {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${token}` }
            });

            if (!res.ok) throw new Error("Error al cambiar estado");

            setCompanies(companies.map(c => c.id === company.id ? { ...c, is_active: !c.is_active } : c));
            setAlertModalData({
                title: "Éxito",
                message: `Empresa ${company.is_active ? 'suspendida' : 'activada'} correctamente`,
                type: "success"
            });
        } catch (err) {
            setAlertModalData({ title: "Error", message: err.message, type: "error" });
        }
    };

    const deleteUser = async (id, force = false) => {
        if (!force) {
            setConfirmModalData({
                title: "Eliminar Usuario",
                message: "¿Seguro que deseas eliminar este usuario?",
                confirmText: "Eliminar",
                type: "danger",
                onConfirm: () => deleteUser(id, true)
            });
            return;
        }

        try {
            const res = await fetch(`${API_BASE}/admin/users/${id}`, {
                method: 'DELETE',
                headers: { 'Authorization': `Bearer ${token}` }
            });

            if (!res.ok) {
                const data = await res.json();
                throw new Error(data.detail || "Error al eliminar");
            }
            await fetchInitialData();
            setAlertModalData({ title: "Éxito", message: "Usuario eliminado", type: "success" });
        } catch (err) {
            console.error('deleteUser error:', err);
            setAlertModalData({ title: "Error", message: err.message, type: "error" });
        }
    };

    const saveCompany = async (companyData) => {
        try {
            const headers = { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` };
            const { username, password, ...rest } = companyData;
            let companyId = companyData.id;

            if (companyId) {
                const payload = { ...rest };
                if (!payload.valid_until) payload.valid_until = null;

                await fetch(`${API_BASE}/companies/${companyId}`, {
                    method: 'PATCH',
                    headers,
                    body: JSON.stringify(payload),
                });

                if (username || password) {
                    await fetch(`${API_BASE}/companies/${companyId}/credentials`, {
                        method: 'PATCH',
                        headers,
                        body: JSON.stringify({ username, password })
                    });
                }
            } else {
                const payload = { ...companyData };
                if (!payload.valid_until) payload.valid_until = null;

                // Ensure max_screens is integer
                payload.max_screens = parseInt(payload.max_screens) || 1;

                await fetch(`${API_BASE}/companies/`, {
                    method: 'POST',
                    headers,
                    body: JSON.stringify(payload),
                });
            }
            setShowCompanyModal(false);
            setSelectedCompany(null);
            fetchInitialData();
            setAlertModalData({ title: "Éxito", message: "Empresa guardada correctamente", type: "success" });
        } catch (err) {
            setAlertModalData({ title: "Error", message: "Error al guardar empresa: " + err.message, type: "error" });
        }
    };

    const saveAdminProfile = async (creds) => {
        try {
            const headers = { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` };
            const res = await fetch(`${API_BASE}/admin/me`, {
                method: 'PATCH',
                headers,
                body: JSON.stringify(creds)
            });
            if (!res.ok) {
                const errData = await res.json();
                throw new Error(errData.detail || "Error al actualizar perfil");
            }
            setAlertModalData({ title: "Éxito", message: "Perfil actualizado correctamente", type: "success" });
            setShowAdminPassModal(false);
        } catch (err) {
            setAlertModalData({ title: "Error", message: err.message, type: "error" });
        }
    };

    const savePayment = async (paymentData) => {
        try {
            const headers = { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` };
            await fetch(`${API_BASE}/admin/payments/create`, {
                method: 'POST',
                headers,
                body: JSON.stringify(paymentData),
            });
            setShowPaymentModal(false);
            fetchInitialData();
        } catch (err) {
            alert('Error');
        }
    };

    const viewDetails = async (comp) => {
        setSelectedCompany(comp);
        try {
            const headers = { 'Authorization': `Bearer ${token}` };
            const res = await fetch(`${API_BASE}/admin/companies/${comp.id}/devices`, { headers });
            const devs = await res.json();
            setCompanyDevices(devs);

            const pRes = await fetch(`${API_BASE}/admin/payments/${comp.id}`, { headers });
            const pData = await pRes.json();
            setDetailsPayments(pData);
            setShowDetailsModal(true);
        } catch (err) { console.error(err); }
    };

    const generateRegistrationCode = async (cid) => {
        console.log('generateRegistrationCode called with cid:', cid);
        console.log('Current state - company:', company, 'localCompany:', localCompany, 'impersonatingCompanyId:', impersonatingCompanyId);

        if (!cid) {
            alert('Error: ID de empresa no disponible');
            console.error('No company ID provided to generateRegistrationCode');
            return;
        }

        try {
            const headers = { 'Authorization': `Bearer ${token}` };
            console.log('Sending request to:', `${API_BASE}/devices/generate-code?company_id=${cid}`);
            const res = await fetch(`${API_BASE}/devices/generate-code?company_id=${cid}`, { method: 'POST', headers });
            const data = await res.json();
            console.log('Response Details:', JSON.stringify(data, null, 2));

            if (!res.ok) {
                console.error('Server returned error:', data);
                throw new Error(data.detail || JSON.stringify(data) || 'Error desconocido del servidor');
            }

            const tvUrl = window.location.origin.replace('8081', '8080'); // Ajuste temporal para dev
            const message = `¡CÓDIGO GENERADO CON ÉXITO!\n\nCÓDIGO: ${data.code}\nEXPIRA EN: ${data.expires_in_minutes} minutos\n\nInstrucciones:\n1. Ve a la TV\n2. Ingresa este código en la pantalla de registro`;

            // Reemplazado alert por modal visual
            setCodeModalData(data);

            // También intentar copiar al portapapeles
            try {
                await navigator.clipboard.writeText(data.code);
                console.log('Código copiado al portapapeles');
            } catch (e) { console.error('No se pudo copiar al portapapeles', e); }

        } catch (err) {
            console.error('CRITICAL Error generating code:', err);
            alert(`ERROR AL VINCULAR:\n${err.message}\n\nRevisa la consola para más detalles.`);
        }
    };

    const handleSaveCompany = async () => {
        if (!localCompany) return;
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/companies/${localCompany.id}`, {
                method: 'PUT',
                headers: {
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${token}`
                },
                body: JSON.stringify(localCompany)
            });

            if (res.ok) {
                const updated = await res.json();
                setCompany(updated);
                setLocalCompany(updated);
                setUnsavedChanges(false);
                setAlertModalData({ title: "Guardado", message: "Cambios guardados exitosamente. Las pantallas se actualizarán en breve.", type: "success" });
            } else {
                const data = await res.json();
                setAlertModalData({ title: "Error", message: data.detail || "Error al guardar cambios", type: "error" });
            }
        } catch (e) {
            console.error("Save Error:", e);
            setAlertModalData({ title: "Error", message: "Error de conexión al guardar", type: "error" });
        } finally {
            setLoading(false);
        }
    };

    const dashboardIsPermitted = (field) => {
        if (view === 'superadmin' || impersonatingCompanyId) return true;
        const perms = company?.client_editable_fields ? company.client_editable_fields.split(',') : [];
        return perms.includes(field);
    };

    const isSuperAdmin = view === 'superadmin' || impersonatingCompanyId !== null;

    const hasPermission = (section, action = 'view') => {
        return isAdmin || userRole === 'admin_master';
    };

    if (view === 'login') {
        return (
            <div className="login-screen">
                <div className="glass-card login-card">
                    <div style={{ textAlign: 'center', marginBottom: '2rem' }}>
                        <img src="/vscreens_logo.png" alt="VScreenS" style={{ height: '360px', maxWidth: '100%', marginBottom: '0', filter: 'drop-shadow(0 4px 15px rgba(0,0,0,0.3))' }} />
                        <p style={{ opacity: 0.6, fontSize: '1.2rem', marginTop: '-20px' }}>Panel de Gestión</p>
                    </div>
                    <form onSubmit={handleLogin}>
                        <label>Usuario o correo electrónico</label>
                        <input type="text" autoComplete="username" value={credentials.username} onChange={e => setCredentials({ ...credentials, username: e.target.value })} required placeholder="usuario o correo" />
                        <label>Contraseña</label>
                        <input type="password" value={credentials.password} onChange={e => setCredentials({ ...credentials, password: e.target.value })} required />

                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '0.5rem', marginBottom: '1rem' }}>
                            <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', margin: 0 }}>
                                <input
                                    type="checkbox"
                                    checked={rememberMe}
                                    onChange={e => setRememberMe(e.target.checked)}
                                    style={{ width: 'auto', margin: 0 }}
                                />
                                <span style={{ fontSize: '0.85rem' }}>Recordarme</span>
                            </label>
                            <a
                                href="#"
                                onClick={(e) => { e.preventDefault(); setShowForgotPassword(true); }}
                                style={{ color: 'var(--primary-color)', fontSize: '0.85rem', textDecoration: 'none' }}
                            >
                                ¿Olvidaste tu contraseña?
                            </a>
                        </div>

                        <button type="submit" className="btn btn-primary" style={{ width: '100%' }} disabled={loading}>Entrar</button>
                    </form>
                </div>
                {/* GLOBAL REPLACEMENT MODALS */}
                {confirmModalData && <Modal isOpen={!!confirmModalData} onClose={() => setConfirmModalData(null)} title={confirmModalData.title || "Confirmación"}>
                    <div style={{ textAlign: 'center', padding: '1rem' }}>
                        <p style={{ fontSize: '1.1rem', marginBottom: '1.5rem', color: 'var(--text-main)' }}>{confirmModalData.message}</p>
                        <div style={{ display: 'flex', gap: '1rem', justifyContent: 'center' }}>
                            <button onClick={() => setConfirmModalData(null)} className="btn btn-secondary" style={{ flex: 1 }}>{confirmModalData.cancelText || "Cancelar"}</button>
                            <button onClick={() => { if (confirmModalData.onConfirm) confirmModalData.onConfirm(); setConfirmModalData(null); }} className={`btn btn-${confirmModalData.type === 'danger' ? 'danger' : 'primary'}`} style={{ flex: 1 }}>{confirmModalData.confirmText || "Confirmar"}</button>
                        </div>
                    </div>
                </Modal>}
                {alertModalData && <Modal isOpen={!!alertModalData} onClose={() => setAlertModalData(null)} title={alertModalData.title || "Aviso"}>
                    <div style={{ textAlign: 'center', padding: '1rem' }}>
                        <div style={{ marginBottom: '1rem' }}>{alertModalData.type === 'error' ? <XCircle size={40} color="var(--error)" /> : <CheckCircle size={40} color="var(--success)" />}</div>
                        <p style={{ fontSize: '1.1rem', marginBottom: '1.5rem', color: 'var(--text-main)' }}>{alertModalData.message}</p>
                        <button onClick={() => setAlertModalData(null)} className="btn btn-primary" style={{ width: '100%' }}>Aceptar</button>
                    </div>
                </Modal>}
                <ForgotPasswordModal isOpen={showForgotPassword} onClose={() => setShowForgotPassword(false)} />
            </div>
        );
    }

    if (view === 'superadmin') {
        const erpUrl = 'https://vscreens-erp.inverpave.com/odoo';
        return (
            <div className="login-page" data-theme={theme}>
                <GlobalStyles />
                <div className="glass-card login-box" style={{ maxWidth: '480px', textAlign: 'center' }}>
                    <img src="/vscreens_logo.png" alt="VScreenS" style={{ width: '200px', marginBottom: '1rem' }} />
                    <div style={{ display: 'inline-flex', alignItems: 'center', gap: '0.5rem', background: 'rgba(16,185,129,0.12)', color: '#10b981', padding: '0.35rem 0.9rem', borderRadius: '999px', fontSize: '0.8rem', fontWeight: 700, marginBottom: '1rem' }}>
                        <ShieldCheck size={16} /> Control Maestro en Odoo ERP
                    </div>
                    <h2 style={{ margin: '0 0 0.75rem 0' }}>Panel de Administración Maestro</h2>
                    <p style={{ opacity: 0.75, fontSize: '0.92rem', lineHeight: 1.6, marginBottom: '1.5rem' }}>
                        La gestión maestra (empresas, planes, facturación TFHKA, usuarios, CRM y mantenimiento) ahora se administra exclusivamente desde <strong>Odoo ERP</strong>. Este portal está reservado para clientes de VScreenS.
                    </p>
                    <a href={erpUrl} className="btn btn-primary" style={{ width: '100%', justifyContent: 'center', marginBottom: '0.75rem', textDecoration: 'none' }}>
                        Ir a Odoo ERP Maestro
                    </a>
                    <button onClick={handleLogout} className="btn btn-secondary" style={{ width: '100%', justifyContent: 'center' }}>
                        <LogOut size={16} /> Cerrar Sesión
                    </button>
                </div>
            </div>
        );
    }

    if (false && view === 'superadmin') {
        const groups = [
            {
                title: "Administración",
                items: [
                    { id: 'companies', label: 'Empresas', icon: <Building size={18} />, perm: 'companies' },
                    { id: 'users', label: 'Usuarios', icon: <Users size={18} />, perm: 'users' },
                    { id: 'devices', label: 'Dispositivos', icon: <Monitor size={18} />, perm: 'devices' },
                    { id: 'payments', label: 'Pagos', icon: <DollarSign size={18} />, perm: 'payments' },
                    { id: 'maintenance', label: 'Mantenimiento', icon: <ShieldCheck size={18} />, perm: 'admin_master' },
                ]
            },
            {
                title: "CRM & Marketing",
                items: [
                    { id: 'ecosystem', label: 'Ecosistema', icon: <Activity size={18} /> },
                    { id: 'crm', label: 'CRM & Auto', icon: <Mail size={18} /> },
                    { id: 'sales', label: 'Ventas', icon: <ShoppingCart size={18} /> },
                ]
            },
            {
                title: "Inteligencia",
                items: [
                    { id: 'seo', label: 'SEO & Analytics', icon: <BarChart size={18} /> },
                ]
            },
            {
                title: "Soporte",
                items: [
                    { id: 'helpdesk', label: 'Tickets', icon: <LifeBuoy size={18} />, badge: supportUnreadCount },
                    { id: 'chat', label: 'Chat Interno', icon: <MessageSquare size={18} /> },
                ]
            },
            {
                title: "Configuración",
                items: [
                    { id: 'global_ad', label: 'Publicidad Global', icon: <Bell size={18} />, perm: 'global_ad' },
                    { id: 'stats', label: 'Estadísticas', icon: <Layout size={18} />, perm: 'stats' },
                ]
            }
        ];

        return (
            <div className="admin-dashboard-layout">
                <GlobalStyles />
                <aside className="admin-sidebar">
                    <div className="sidebar-header-custom">
                        <img src="/vscreens_logo.png" alt="Logo" style={{ height: '60px', marginBottom: '0.5rem' }} />
                        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
                            <div style={{ fontWeight: '900', fontSize: '1.2rem', color: 'var(--primary-color)', lineHeight: 1, letterSpacing: '0.1rem' }}>MASTER</div>
                            <div style={{ fontSize: '0.6rem', opacity: 0.5, fontWeight: 'bold', textTransform: 'uppercase', marginTop: '0.2rem' }}>Network Control Center</div>
                        </div>
                    </div>
                    <div className="sidebar-content-custom">
                        {groups.map(group => (
                            <div key={group.title} className="sidebar-group-custom">
                                <div className="sidebar-group-title-custom">{group.title}</div>
                                {group.items.map(item => {
                                    const isAllowed = isAdmin || isMaster || !item.perm || hasPermission(item.perm);
                                    if (!isAllowed) return null;
                                    return (
                                        <button
                                            key={item.id}
                                            className={`sidebar-item-custom ${adminTab === item.id ? 'active' : ''}`}
                                            onClick={() => setAdminTab(item.id)}
                                        >
                                            {item.icon}
                                            <span style={{ flex: 1 }}>{item.label}</span>
                                            {item.badge > 0 && <span className="sidebar-badge-custom">{item.badge}</span>}
                                        </button>
                                    );
                                })}
                            </div>
                        ))}
                    </div>
                    <div className="sidebar-footer-custom">
                        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', padding: '0.5rem' }}>
                            <ThemeSwitch theme={theme} toggle={toggleTheme} />
                            <div style={{ flex: 1 }}></div>
                            <button onClick={() => setShowAdminPassModal(true)} className="btn" title="Perfil" style={{ padding: '0.5rem' }}><Key size={18} /></button>
                            <button onClick={handleLogout} className="btn" style={{ padding: '0.5rem', color: '#f43f5e' }} title="Salir"><LogOut size={18} /></button>
                        </div>
                    </div>
                </aside>

                <main className="admin-main-content">
                    <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '2rem' }}>
                        <div style={{ textTransform: 'uppercase', fontSize: '0.75rem', fontWeight: 'bold', opacity: 0.5, letterSpacing: '0.1rem' }}>
                            VScreenS / {adminTab.replace('_', ' ')}
                        </div>
                        {Number(bcvRate) > 0 && (
                            <div className="glass-card" style={{ padding: '0.4rem 1rem', fontSize: '0.8rem', fontWeight: 'bold', display: 'flex', alignItems: 'center', gap: '0.5rem', border: '1px solid var(--primary-color)' }}>
                                <span style={{ opacity: 0.6 }}>BCV:</span> {bcvRate} Bs.
                            </div>
                        )}
                    </header>

                    {adminTab === 'helpdesk' && <Helpdesk token={token} userRole={userRole} />}

                    {adminTab === 'companies' && !showCompanyForm && (
                        <div className="glass-card">
                            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '1.5rem', alignItems: 'center' }}>
                                <div>
                                    <h1 style={{ fontSize: '1.4rem', fontWeight: 'bold', color: 'var(--primary-color)' }}>Empresas Registradas</h1>
                                    <p style={{ fontSize: '0.8rem', opacity: 0.6 }}>Gestione los clientes y sus planes activos</p>
                                </div>
                                {hasPermission('companies', 'create') && (
                                    <button className="btn btn-primary" style={{ padding: '0.7rem 1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }} onClick={() => handleEditCompany(null)}><Plus size={20} /> Nueva Empresa</button>
                                )}
                            </div>
                            <div className="table-responsive">
                                <table className="admin-table">
                                    <thead><tr><th>Empresa</th><th>Plan</th><th>Screens</th><th>Estado</th><th>Vencimiento</th><th>Acciones</th></tr></thead>
                                    <tbody>
                                        {companies.map(c => (
                                            <tr key={c.id}>
                                                <td style={{ fontWeight: '600' }}>{c.name}</td>
                                                <td style={{ textTransform: 'uppercase', fontSize: '0.8rem' }}>{c.plan}</td>
                                                <td><span className="badge-screens">{c.total_screens} / {c.max_screens} TV</span></td>
                                                <td>
                                                    <span className={`badge-status ${c.is_active ? 'active' : 'inactive'}`}>
                                                        {c.is_active ? '✓ Activo' : '✗ Suspendido'}
                                                    </span>
                                                </td>
                                                <td style={{ fontSize: '0.8rem' }}>{c.valid_until ? new Date(c.valid_until).toLocaleDateString() : 'N/A'}</td>
                                                <td style={{ display: 'flex', justifyContent: 'flex-end' }}>
                                                    <div className="action-buttons">
                                                        <Tooltip text="Enviar Email"><button onClick={() => handleOpenEmailModal(c)} className="action-btn" style={{ color: '#a855f7' }}><Mail size={16} /></button></Tooltip>
                                                        <Tooltip text="Editar Configuración"><button onClick={() => handleEditCompany(c)} className="action-btn edit"><Edit size={16} /></button></Tooltip>
                                                        <Tooltip text="Gestionar Contenido TV"><button onClick={() => handleImpersonate(c)} className="action-btn impersonate"><Monitor size={16} /></button></Tooltip>
                                                        <Tooltip text={c.is_active ? "Suspender Servicio" : "Reactivar Servicio"}>
                                                            <button onClick={() => toggleCompanyStatus(c)} className={`action-btn ${c.is_active ? 'suspend' : 'activate'}`} style={{ color: c.is_active ? 'var(--error)' : 'var(--success)' }}>
                                                                <Power size={16} />
                                                            </button>
                                                        </Tooltip>
                                                        <Tooltip text="Estadísticas / Detalles"><button onClick={() => viewDetails(c)} className="action-btn view"><Eye size={16} /></button></Tooltip>
                                                        <Tooltip text="Eliminar Empresa"><button onClick={() => deleteCompany(c.id)} className="action-btn suspend"><Trash2 size={16} /></button></Tooltip>
                                                    </div>
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}

                    {adminTab === 'companies' && showCompanyForm && (
                        <div className="full-page-form">
                            <div className="form-container">
                                <CompanyForm
                                    onGenerateCode={generateRegistrationCode}
                                    company={selectedCompany}
                                    isSuperAdmin={true}
                                    activeUsers={users.filter(u => u.company_id === selectedCompany?.id)}
                                    activeDevices={allDevices.filter(d => d.company_id === selectedCompany?.id)}
                                    onSave={async (data) => {
                                        await saveCompany(data);
                                        setShowCompanyForm(false);
                                    }}
                                    onCancel={() => setShowCompanyForm(false)}
                                    onChange={(data) => setLocalCompany(data)}
                                />
                            </div>
                        </div>
                    )}

                    {adminTab === 'users' && (
                        <div className="glass-card">
                            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '1.5rem', alignItems: 'center' }}>
                                <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Users size={20} /> Gestión de Usuarios</h2>
                                {isMaster && (
                                    <button className="btn btn-primary" onClick={() => setShowUserModal(true)} style={{ display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                                        <Plus size={18} /> Crear Usuario
                                    </button>
                                )}
                            </div>
                            <div className="table-responsive">
                                <table className="admin-table">
                                    <thead><tr><th>Usuario</th><th>Empresa</th><th>Rol</th><th>Estatus</th><th>Acciones</th></tr></thead>
                                    <tbody>
                                        {users.map(u => (
                                            <tr key={u.id}>
                                                <td style={{ fontWeight: '600' }}>{u.username}</td>
                                                <td>{companies.find(c => c.id === u.company_id)?.name || 'N/A'}</td>
                                                <td>
                                                    <span className={`badge-role ${u.role}`}>
                                                        {u.role === 'admin_master' && 'Super Admin'}
                                                        {u.role === 'admin_empresa' && 'Admin Empresa'}
                                                        {u.role === 'operador_empresa' && 'Operador Empresa'}
                                                    </span>
                                                </td>
                                                <td>
                                                    <span className={`badge-status ${u.is_active !== false ? 'active' : 'inactive'}`}>
                                                        {u.is_active !== false ? 'Activo' : 'Inactivo'}
                                                    </span>
                                                </td>
                                                <td style={{ display: 'flex', gap: '5px' }}>
                                                    <Tooltip text="Editar Usuario">
                                                        <button onClick={() => {
                                                            setEditingUser(u);
                                                            setShowUserModal(true);
                                                        }} className="action-btn edit">
                                                            <Edit size={16} />
                                                        </button>
                                                    </Tooltip>
                                                    <Tooltip text={u.is_active !== false ? "Suspender Usuario" : "Activar Usuario"}>
                                                        <button onClick={async () => {
                                                            try {
                                                                const newStatus = u.is_active === false;
                                                                const res = await fetch(`${API_BASE}/admin/users/${u.id}/status?is_active=${newStatus}`, {
                                                                    method: 'PATCH',
                                                                    headers: { 'Authorization': `Bearer ${token}` }
                                                                });
                                                                if (res.ok) fetchInitialData();
                                                                else alert("Error al cambiar estado");
                                                            } catch (e) { alert("Error"); }
                                                        }} className={`action-btn ${u.is_active !== false ? 'suspend' : 'activate'}`}>
                                                            {u.is_active !== false ? <XCircle size={16} /> : <CheckCircle size={16} />}
                                                        </button>
                                                    </Tooltip>
                                                    <Tooltip text="Eliminar Usuario">
                                                        <button onClick={() => deleteUser(u.id)} className="action-btn delete"><Trash2 size={16} /></button>
                                                    </Tooltip>
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}

                    {adminTab === 'devices' && (
                        <div className="glass-card">
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
                                <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Monitor size={20} /> Gestión de Dispositivos</h2>
                            </div>

                            {allDevices.length === 0 ? (
                                <div style={{ textAlign: 'center', padding: '2rem', opacity: 0.6 }}>
                                    <Monitor size={48} style={{ marginBottom: '1rem', opacity: 0.5 }} />
                                    <p>No se encontraron pantallas vinculadas.</p>
                                </div>
                            ) : (
                                Object.entries(allDevices.reduce((acc, d) => {
                                    const cName = d.company_name || companies.find(c => c.id === d.company_id)?.name || 'Sin Asignar';
                                    if (!acc[cName]) acc[cName] = [];
                                    acc[cName].push(d);
                                    return acc;
                                }, {})).map(([compName, devs]) => (
                                    <div key={compName} className="company-group" style={{ marginBottom: '2rem' }}>
                                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.8rem', borderBottom: '1px solid rgba(255,255,255,0.1)', paddingBottom: '0.5rem' }}>
                                            <Building size={16} color="var(--primary-color)" />
                                            <h3 style={{ fontSize: '1rem', flex: 1, margin: 0, color: '#f3f4f6' }}>{compName} <span style={{ fontSize: '0.7rem', opacity: 0.6, background: 'rgba(255,255,255,0.1)', padding: '2px 6px', borderRadius: '4px', marginLeft: '0.5rem' }}>{devs.length} Pantallas</span></h3>
                                            <button
                                                onClick={() => generateRegistrationCode(devs[0]?.company_id)}
                                                style={{ background: 'var(--primary-color)', border: 'none', borderRadius: '4px', color: 'white', padding: '0.2rem 0.5rem', cursor: 'pointer', fontSize: '0.7rem', display: 'flex', alignItems: 'center', gap: '0.2rem' }}
                                            >
                                                <Monitor size={12} /> Vincular
                                            </button>
                                        </div>
                                        <div className="table-responsive">
                                            <table className="admin-table">
                                                <thead><tr><th>Nombre</th><th>Empresa</th><th>UUID</th><th>Estado</th><th>Acciones</th></tr></thead>
                                                <tbody>
                                                    {devs.map(d => (
                                                        <tr key={d.id}>
                                                            <td>
                                                                <div style={{ fontWeight: 'bold' }}>{d.name}</div>
                                                            </td>
                                                            <td style={{ fontSize: '0.85rem', opacity: 0.7 }}>{compName}</td>
                                                            <td style={{ fontSize: '0.7rem', opacity: 0.5, fontFamily: 'monospace' }}>{d.uuid}</td>
                                                            <td>
                                                                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                                                                    <span className={`badge-status ${d.is_online ? 'active' : 'inactive'}`} style={{ fontSize: '0.7rem' }}>
                                                                        {d.is_online ? '● Online' : '○ Offline'}
                                                                    </span>
                                                                    <span className={`badge-status ${d.is_active ? 'active' : 'inactive'}`} style={{ background: d.is_active ? 'rgba(16, 185, 129, 0.1)' : 'rgba(244, 63, 94, 0.1)', color: d.is_active ? '#10b981' : '#f43f5e', fontSize: '0.7rem' }}>
                                                                        {d.is_active ? 'HABILITADO' : 'SUSPENDIDO'}
                                                                    </span>
                                                                </div>
                                                            </td>
                                                            <td>
                                                                <div className="action-buttons">
                                                                    <Tooltip text={d.is_active ? "Suspender Pantalla" : "Reactivar Pantalla"}>
                                                                        <button
                                                                            onClick={() => toggleDeviceStatus(d)}
                                                                            className={`action-btn ${d.is_active ? 'suspend' : 'activate'}`}
                                                                        >
                                                                            {d.is_active ? <XCircle size={16} /> : <CheckCircle size={16} />}
                                                                        </button>
                                                                    </Tooltip>
                                                                    <Tooltip text="Identificar Pantalla (Ping)">
                                                                        <button onClick={() => handlePingTV(d.uuid)} className="action-btn" style={{ color: '#fbbf24', background: 'rgba(251, 191, 36, 0.1)' }}>
                                                                            <Wifi size={16} />
                                                                        </button>
                                                                    </Tooltip>
                                                                    <Tooltip text="Renombrar / Editar">
                                                                        <button onClick={() => handleRenameClick(d)} className="action-btn edit"><Edit size={16} /></button>
                                                                    </Tooltip>
                                                                    <Tooltip text="Eliminar Dispositivo">
                                                                        <button onClick={() => deleteDevice(d.uuid)} className="action-btn delete"><Trash2 size={16} /></button>
                                                                    </Tooltip>
                                                                </div>
                                                            </td>
                                                        </tr>
                                                    ))}
                                                </tbody>
                                            </table>
                                        </div>
                                    </div>
                                ))
                            )}
                        </div>
                    )}

                    {adminTab === 'payments' && (
                        <div className="glass-card">
                            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '1.5rem', alignItems: 'center' }}>
                                <h2 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}><DollarSign size={20} /> Historial de Pagos</h2>
                                <button className="btn btn-primary" onClick={() => setShowPaymentModal(true)}><Plus size={18} /> Registrar Pago</button>
                            </div>
                            <div className="table-responsive">
                                <table className="admin-table">
                                    <thead><tr><th>Fecha</th><th>Empresa</th><th>Monto</th><th>Método</th><th>Acciones</th></tr></thead>
                                    <tbody>
                                        {payments.map(p => (
                                            <tr key={p.id}>
                                                <td>{new Date(p.payment_date).toLocaleDateString()}</td>
                                                <td style={{ fontWeight: '500' }}>{companies.find(c => c.id === p.company_id)?.name || p.company_id}</td>
                                                <td style={{ color: '#10b981', fontWeight: 'bold' }}>{p.currency} {p.amount}</td>
                                                <td style={{ fontSize: '0.8rem', opacity: 0.7 }}>{p.payment_method}</td>
                                                <td>
                                                    <button onClick={() => deletePayment(p.id)} className="action-btn suspend" title="Eliminar Pago"><Trash2 size={16} /></button>
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    )}
                    {adminTab === 'global_ad' && (
                        <div className="glass-card">
                            <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Bell size={20} /> Publicidad Global</h2>
                            <MasterAdManager token={token} />
                        </div>
                    )}

                    {adminTab === 'ecosystem' && (
                        <div className="glass-card">
                            <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Activity size={20} /> Estatus del Ecosistema VScreenS</h2>
                            <EcosystemDashboard token={token} />
                        </div>
                    )}

                    {adminTab === 'crm' && (
                        <div className="glass-card">
                            <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Calendar size={20} /> CRM: Automatización y Calendario</h2>
                            <CrmPanel token={token} />
                        </div>
                    )}

                    {adminTab === 'sales' && (
                        <div className="glass-card">
                            <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><ShoppingCart size={20} /> Ventas: Marketing y Afiliados</h2>
                            <SalesPanel token={token} />
                        </div>
                    )}

                    {adminTab === 'stats' && (
                        <div className="glass-card">
                            <h2>Estadísticas Generales</h2>
                            {stats && (
                                <div className="stats-grid" style={{ marginTop: '1rem' }}>
                                    <div className="stat-card"><div className="value">{stats.total_companies}</div><div className="label">Empresas</div></div>
                                    <div className="stat-card"><div className="value">{stats.total_screens}</div><div className="label">Pantallas</div></div>
                                    <div className="stat-card"><div className="value">${stats.monthly_revenue}</div><div className="label">Este Mes</div></div>
                                </div>
                            )}
                        </div>
                    )}

                    {adminTab === 'chat' && (
                        <div className="glass-card">
                            <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><MessageSquare size={20} /> Chat Interno</h2>
                            <ChatPanel token={token} currentUser={safeParse(localStorage.getItem('user'), {})} />
                        </div>
                    )}

                    {adminTab === 'seo' && (
                        <div className="glass-card">
                            <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><BarChart size={20} /> SEO & Analítica de Landing</h2>
                            <SeoPanel token={token} />
                        </div>
                    )}
                    {adminTab === 'maintenance' && (
                        <div className="glass-card">
                            <h2 style={{ marginBottom: '1.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><ShieldCheck size={20} /> Mantenimiento del Sistema</h2>
                            <MaintenancePanel token={token} />
                        </div>
                    )}

                    <Modal isOpen={showAdminPassModal} onClose={() => setShowAdminPassModal(false)} title="Mi Perfil Master">
                        <AdminProfileForm onSave={saveAdminProfile} onCancel={() => setShowAdminPassModal(false)} />
                    </Modal>
                    <Modal isOpen={showCompanyModal} onClose={() => setShowCompanyModal(false)} title={selectedCompany ? 'Editar' : 'Nueva'}>
                        <CompanyForm company={selectedCompany} onSave={saveCompany} onCancel={() => setShowCompanyModal(false)} isSuperAdmin={true} onGenerateCode={generateRegistrationCode} />
                    </Modal>
                    <Modal isOpen={showPaymentModal} onClose={() => setShowPaymentModal(false)} title="Nuevo Pago">
                        <PaymentForm companies={companies} onSave={savePayment} onCancel={() => setShowPaymentModal(false)} />
                    </Modal>
                    <Modal isOpen={showUserModal} onClose={() => { setShowUserModal(false); setEditingUser(null); }} title={editingUser ? "Editar Usuario" : "Crear Nuevo Usuario"}>
                        <UserForm
                            companies={companies}
                            initialData={editingUser}
                            onSave={async (u) => {
                                const url = editingUser
                                    ? `${API_BASE}/admin/users/${editingUser.id}`
                                    : `${API_BASE}/admin/users/`;
                                const method = editingUser ? 'PATCH' : 'POST';

                                const res = await fetch(url, {
                                    method,
                                    headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                                    body: JSON.stringify(u)
                                });
                                if (res.ok) {
                                    alert(editingUser ? "Usuario actualizado" : "Usuario creado");
                                    setShowUserModal(false);
                                    setEditingUser(null);
                                    fetchInitialData();
                                } else {
                                    const err = await res.json();
                                    alert("Error: " + (err.detail || "No se pudo guardar"));
                                }
                            }}
                            onCancel={() => { setShowUserModal(false); setEditingUser(null); }}
                        />
                    </Modal>
                    <Modal isOpen={showDetailsModal} onClose={() => setShowDetailsModal(false)} title="Detalles Empresa">
                        {selectedCompany && (
                            <div>
                                <h3>Dispositivos ({companyDevices.length}/{selectedCompany.max_screens})</h3>
                                <ul>{companyDevices.map(d => <li key={d.id}>{d.name}</li>)}</ul>
                            </div>
                        )}
                    </Modal>

                    <Modal isOpen={!!codeModalData} onClose={() => setCodeModalData(null)} title="Vincular Nueva Pantalla">
                        {codeModalData && (
                            <div style={{ textAlign: 'center', padding: '1rem' }}>
                                <div style={{ marginBottom: '1rem' }}>
                                    <Monitor size={48} color="var(--primary-color)" style={{ opacity: 0.8 }} />
                                </div>
                                <h3 style={{ margin: '0 0 1rem 0' }}>Código de Vinculación</h3>
                                <p style={{ opacity: 0.7, marginBottom: '0.5rem' }}>Ingresa el siguiente código en tu TV:</p>

                                <div style={{
                                    background: 'rgba(0,0,0,0.3)',
                                    padding: '1.5rem',
                                    borderRadius: '16px',
                                    marginBottom: '1.5rem',
                                    border: '2px dashed var(--primary-color)',
                                    display: 'inline-block',
                                    minWidth: '280px'
                                }}>
                                    <div style={{
                                        fontSize: '3.5rem',
                                        fontWeight: 'bold',
                                        letterSpacing: '8px',
                                        color: '#10b981',
                                        fontFamily: 'monospace',
                                        lineHeight: 1
                                    }}>
                                        {codeModalData.code}
                                    </div>
                                </div>

                                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', alignItems: 'center', opacity: 0.6, fontSize: '0.9rem' }}>
                                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                        <Clock size={16} /> Expira en {codeModalData.expires_in_minutes} minutos
                                    </div>
                                    <div>El código fue copiado al portapapeles</div>
                                </div>

                                <button onClick={() => setCodeModalData(null)} className="btn btn-primary" style={{ width: '100%', marginTop: '2rem', justifyContent: 'center', padding: '1rem', fontSize: '1.1rem' }}>
                                    Entendido
                                </button>
                            </div>
                        )}
                    </Modal>
                    {/* GLOBAL REPLACEMENT MODALS */}
                    {confirmModalData && <Modal isOpen={!!confirmModalData} onClose={() => setConfirmModalData(null)} title={confirmModalData.title || "Confirmación"}>
                        <div style={{ textAlign: 'center', padding: '1rem' }}>
                            <p style={{ fontSize: '1.1rem', marginBottom: '1.5rem', color: 'var(--text-main)' }}>{confirmModalData.message}</p>
                            <div style={{ display: 'flex', gap: '1rem', justifyContent: 'center' }}>
                                <button onClick={() => setConfirmModalData(null)} className="btn btn-secondary" style={{ flex: 1 }}>{confirmModalData.cancelText || "Cancelar"}</button>
                                <button onClick={() => { if (confirmModalData.onConfirm) confirmModalData.onConfirm(); setConfirmModalData(null); }} className={`btn btn-${confirmModalData.type === 'danger' ? 'danger' : 'primary'}`} style={{ flex: 1 }}>{confirmModalData.confirmText || "Confirmar"}</button>
                            </div>
                        </div>
                    </Modal>}
                    {alertModalData && <Modal isOpen={!!alertModalData} onClose={() => setAlertModalData(null)} title={alertModalData.title || "Aviso"}>
                        <div style={{ textAlign: 'center', padding: '1rem' }}>
                            <div style={{ marginBottom: '1rem' }}>{alertModalData.type === 'error' ? <XCircle size={40} color="var(--error)" /> : <CheckCircle size={40} color="var(--success)" />}</div>
                            <p style={{ fontSize: '1.1rem', marginBottom: '1.5rem', color: 'var(--text-main)' }}>{alertModalData.message}</p>
                            <button onClick={() => setAlertModalData(null)} className="btn btn-primary" style={{ width: '100%' }}>Aceptar</button>
                        </div>
                    </Modal>}
                    <Modal isOpen={!!editingDevice} onClose={() => setEditingDevice(null)} title="Renombrar Dispositivo">
                        <div style={{ padding: '1rem' }}>
                            <label style={{ display: 'block', marginBottom: '0.5rem' }}>Nuevo Nombre</label>
                            <input
                                type="text"
                                value={renameDeviceName}
                                onChange={e => setRenameDeviceName(e.target.value)}
                                className="form-control"
                                style={{ width: '100%', padding: '0.8rem', marginBottom: '1.5rem', background: 'rgba(255,255,255,0.05)', color: '#fff', border: '1px solid rgba(255,255,255,0.1)' }}
                                autoFocus
                            />
                            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '1rem' }}>
                                <button onClick={() => setEditingDevice(null)} className="btn btn-secondary">Cancelar</button>
                                <button onClick={handleRenameSubmit} className="btn btn-primary">Guardar Cambios</button>
                            </div>
                        </div>
                    </Modal>
                </main>
                <Modal isOpen={showEmailModal} onClose={() => setShowEmailModal(false)} title={`✉️ Enviar Email a: ${emailData.company?.name}`}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                        <div style={{ fontSize: '0.85rem', opacity: 0.7 }}>Email destino: <strong>{emailData.company?.email}</strong></div>
                        <div>
                            <label className="label">Plantilla (Opcional)</label>
                            <select value={emailData.template_id} onChange={e => { const tid = parseInt(e.target.value); const t = emailTemplates.find(emp => emp.id === tid); setEmailData({ ...emailData, template_id: tid, subject: t ? t.subject : emailData.subject, body: t ? t.body : emailData.body }); }} className="input-field" style={{ background: 'rgba(255,255,255,0.05)', border: '1px solid rgba(255,255,255,0.1)', color: 'white', width: '100%', padding: '0.5rem', borderRadius: '8px' }}>
                                <option value="">-- Sin plantilla / Personalizado --</option>
                                {emailTemplates.filter(t => t.is_active).map(t => <option key={t.id} value={t.id}>{t.name} ({t.category})</option>)}
                            </select>
                        </div>
                        <div><label className="label">Asunto</label><input className="input-field" value={emailData.subject} onChange={e => setEmailData({ ...emailData, subject: e.target.value })} placeholder="Asunto..." style={{ background: 'rgba(255,255,255,0.05)', border: '1px solid rgba(255,255,255,0.1)', color: 'white', width: '100%', padding: '0.5rem', borderRadius: '8px' }} /></div>
                        <div><label className="label">Mensaje (HTML)</label><textarea className="input-field" rows={8} value={emailData.body} onChange={e => setEmailData({ ...emailData, body: e.target.value })} placeholder="Contenido..." style={{ fontFamily: 'monospace', background: 'rgba(255,255,255,0.05)', border: '1px solid rgba(255,255,255,0.1)', color: 'white', width: '100%', padding: '0.5rem', borderRadius: '8px' }} /></div>
                        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '0.5rem' }}>
                            <button className="btn" onClick={() => setShowEmailModal(false)}>Cancelar</button>
                            <button className="btn btn-primary" onClick={handleSendEmail} disabled={emailSending || !emailData.subject || !emailData.body}>{emailSending ? 'Enviando...' : 'Enviar Email'}</button>
                        </div>
                    </div>
                </Modal>
            </div>
        );
    }

    if (view === 'operator') {
        return <OperatorView company={localCompany || company} token={token} onLogout={handleLogout} />;
    }

    if (view === 'client' && !company) {
        return (
            <div className="loading" style={{ flexDirection: 'column', gap: '1rem' }}>
                <div>Cargando datos de empresa...</div>
                <button onClick={handleLogout} className="btn" style={{ marginTop: '1rem', background: 'white', color: 'black', padding: '0.6rem 1.2rem', borderRadius: '8px', zIndex: 1000 }}>Cerrar Sesión</button>
            </div>
        );
    }

    // CLIENT VIEW
    return (
        <div className="dashboard-container">
            <GlobalStyles />
            <header className="dash-header">
                <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                    <img src="/vscreens_logo.png" alt="VScreenS" className="app-logo" style={{ height: '125px' }} />
                    <div>
                        <h1 style={{ fontSize: '1.4rem', margin: 0 }}>VScreenS</h1>
                        <p style={{ opacity: 0.6, fontSize: '0.8rem', margin: 0 }}>{localCompany?.name} | Panel de Control</p>
                    </div>
                </div>
                <div style={{ display: 'flex', gap: '0.8rem', alignItems: 'center' }}>
                    <ThemeSwitch theme={theme} toggle={toggleTheme} />
                    {unsavedChanges && (
                        <div style={{ display: 'flex', gap: '1rem', alignItems: 'center' }}>
                            <button
                                onClick={() => {
                                    handleLocalChange({}); // Trigger a re-render/sync
                                    sendToPreview(localCompany);
                                }}
                                className="btn btn-secondary"
                                style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}
                            >
                                <RefreshCw size={16} /> Sincronizar
                            </button>
                            <button onClick={saveAllChanges} className="btn btn-primary" style={{ animation: 'pulse 2s infinite', boxShadow: '0 0 15px rgba(16, 185, 129, 0.4)' }}>
                                <Power size={18} /> {loading ? 'Enviando...' : 'Aplicar en Vivo'}
                            </button>
                        </div>
                    )}
                    {impersonatingCompanyId ? (
                        <button onClick={exitImpersonation} className="btn" style={{ background: '#f59e0b', color: '#000', fontWeight: 'bold' }}>Volver Master</button>
                    ) : (
                        <button onClick={handleLogout} className="btn" style={{ background: 'rgba(244, 63, 94, 0.1)', color: '#f43f5e' }}><LogOut size={18} /></button>
                    )}
                </div>
            </header>

            <div className="grid-2" style={{ gridTemplateColumns: 'minmax(0, 1.2fr) minmax(0, 0.8fr)', alignItems: 'start' }}>
                {/* EDITOR SIDE */}
                <div className="glass-card" style={{ display: 'flex', flexDirection: 'column', minHeight: '70vh', borderTop: '4px solid var(--primary-color)' }}>
                    <div className="tabs-navigation" style={{ display: 'flex', gap: '5px', marginBottom: '1.5rem', borderBottom: '1px solid var(--border-color)', paddingBottom: '0.5rem', overflowX: 'auto' }}>
                        {[
                            { id: 'profile', icon: Building, label: 'Perfil' },
                            // { id: 'management', icon: HardDrive, label: 'Menú' } REMOVED
                            { id: 'sidebar_tab', icon: Layout, label: 'Barra Lateral' },
                            { id: 'bottombar_tab', icon: MessageSquare, label: 'Barra Inferior' },
                            { id: 'videos', icon: PlaySquare, label: 'Videos' },
                            { id: 'messaging', icon: Mail, label: 'Mensajería' },
                            { id: 'users', icon: Users, label: 'Usuarios' },
                            { id: 'helpdesk', icon: LifeBuoy, label: 'Soporte', badge: supportUnreadCount }
                        ].filter(tab => {
                            const pf = localCompany?.plan_features || {};
                            if (tab.id === 'users' && (userRole === 'user_basic' || pf.allow_multi_user === false || (pf.max_users && Number(pf.max_users) <= 1))) return false;
                            if (tab.id === 'sidebar_tab' && pf.allow_sidebar === false) return false;
                            if (tab.id === 'bottombar_tab' && pf.allow_bottom_bar === false) return false;
                            if (tab.id === 'videos' && pf.allow_video_playlist === false && pf.allow_priority_content === false) return false;
                            if (tab.id === 'helpdesk' && pf.allow_helpdesk === false) return false;
                            return true;
                        }).map(tab => (
                            <button
                                key={tab.id}
                                onClick={() => setClientTab(tab.id)}
                                className={`btn ${clientTab === tab.id ? 'btn-primary' : ''}`}
                                style={{ flex: 1, fontSize: '0.7rem', whiteSpace: 'nowrap', padding: '0.6rem 0.3rem', position: 'relative' }}
                            >
                                <tab.icon size={14} /> {tab.label}
                                {tab.badge > 0 && (
                                    <span style={{
                                        position: 'absolute',
                                        top: '2px',
                                        right: '2px',
                                        background: '#f43f5e',
                                        color: 'white',
                                        borderRadius: '50%',
                                        width: '16px',
                                        height: '16px',
                                        fontSize: '0.65rem',
                                        display: 'flex',
                                        alignItems: 'center',
                                        justifyContent: 'center',
                                        fontWeight: 'bold',
                                        border: '2px solid var(--card-bg)',
                                        boxShadow: '0 0 5px rgba(244, 63, 94, 0.5)'
                                    }}>
                                        {tab.badge}
                                    </span>
                                )}
                            </button>
                        ))}
                    </div>

                    <div className="tab-content" style={{ flex: 1 }}>
                        {clientTab === 'profile' && (() => {
                            const isEditable = (f) => {
                                if (isAdmin) return true;
                                const allowed = (localCompany?.client_editable_fields || "").split(",").map(i => i.trim());
                                return allowed.includes(f);
                            };

                            return (
                                <div className="company-form-full">
                                    <div className="form-sections-grid" style={{ gridTemplateColumns: '1fr' }}>
                                        <div className="form-section">
                                            <div className="section-title"><Building size={20} /> Información de Negocio</div>
                                            <div className="section-fields">
                                                <div className="field-group">
                                                    <label>Nombre Comercial</label>
                                                    <input value={localCompany?.name || ''} onChange={e => handleLocalChange({ name: e.target.value })} disabled={!isEditable('name')} />
                                                </div>
                                                <div className="field-group">
                                                    <label>RIF / Documento</label>
                                                    <input value={localCompany?.rif || ''} onChange={e => handleLocalChange({ rif: e.target.value })} disabled={!isEditable('rif')} />
                                                </div>
                                                <div className="field-group">
                                                    <label>Teléfono / WhatsApp</label>
                                                    <input value={localCompany?.phone || ''} onChange={e => handleLocalChange({ phone: e.target.value })} disabled={!isEditable('phone')} />
                                                </div>
                                                <div className="field-group">
                                                    <label>Email de Contacto</label>
                                                    <input value={localCompany?.email || ''} onChange={e => handleLocalChange({ email: e.target.value })} disabled={!isEditable('email')} />
                                                </div>
                                                <div className="field-group">
                                                    <label>WhatsApp (Link o Número)</label>
                                                    <input value={localCompany?.whatsapp || ''} onChange={e => handleLocalChange({ whatsapp: e.target.value })} disabled={!isEditable('whatsapp')} placeholder="+58412..." />
                                                </div>
                                                <div className="field-group">
                                                    <label>Instagram (@usuario)</label>
                                                    <input value={localCompany?.instagram || ''} onChange={e => handleLocalChange({ instagram: e.target.value })} disabled={!isEditable('instagram')} placeholder="@comercio" />
                                                </div>
                                                <div className="field-group">
                                                    <label>Facebook / Otros</label>
                                                    <input value={localCompany?.facebook || ''} onChange={e => handleLocalChange({ facebook: e.target.value })} disabled={!isEditable('facebook')} />
                                                </div>
                                                <div className="field-group">
                                                    <label>TikTok</label>
                                                    <input value={localCompany?.tiktok || ''} onChange={e => handleLocalChange({ tiktok: e.target.value })} disabled={!isEditable('tiktok')} />
                                                </div>
                                                <div className="field-group full">
                                                    <label>Dirección Física</label>
                                                    <textarea value={localCompany?.address || ''} onChange={e => handleLocalChange({ address: e.target.value })} rows={2} disabled={!isEditable('address')}></textarea>
                                                </div>
                                            </div>
                                        </div>

                                        <div className="form-section" style={{ marginTop: '2rem', borderTop: '1px solid var(--border-color)', paddingTop: '2rem' }}>
                                            <div className="section-title"><Monitor size={20} /> Gestión de Pantallas (TVs)</div>
                                            <div className="grid-2">
                                                <div className="glass-card" style={{ background: 'var(--bg-app)', padding: '1.2rem', border: '1px solid var(--border-color)' }}>
                                                    <label style={{ color: 'var(--text-secondary)' }}>Estatus del Plan</label>
                                                    <div style={{ fontWeight: 'bold', textTransform: 'uppercase', color: 'var(--accent-color)', fontSize: '1.4rem' }}>{localCompany?.plan} Plan</div>
                                                    <div style={{ fontSize: '0.8rem', opacity: 0.85, color: 'var(--text-main)', marginTop: '0.5rem' }}>
                                                        Capacidad: <strong>{companyDevices.length} / {localCompany?.max_screens || 'Ilimitadas'}</strong> TVs en uso.
                                                    </div>
                                                    <div style={{ fontSize: '0.8rem', opacity: 0.85, color: 'var(--text-main)', marginTop: '0.35rem' }}>
                                                        Vigente hasta: <strong>{localCompany?.valid_until ? new Date(localCompany.valid_until).toLocaleDateString() : 'Sin vencimiento'}</strong>
                                                    </div>
                                                    <a href="https://vscreens.inverpave.com/shop" target="_blank" rel="noreferrer" className="btn btn-secondary" style={{ marginTop: '0.75rem', width: '100%', justifyContent: 'center', fontSize: '0.8rem', textDecoration: 'none' }}>
                                                        Renovar o Mejorar Plan
                                                    </a>
                                                </div>
                                                <div className="glass-card" style={{ background: 'var(--bg-app)', padding: '1.2rem', border: '1px solid var(--border-color)', display: 'flex', alignItems: 'center' }}>
                                                    <button
                                                        onClick={() => {
                                                            const companyId = impersonatingCompanyId || company?.id || localCompany?.id;
                                                            console.log('Vincular button clicked. Using company ID:', companyId);
                                                            generateRegistrationCode(companyId);
                                                        }}
                                                        className="btn btn-primary"
                                                        style={{ width: '100%', padding: '1rem' }}
                                                        disabled={companyDevices.length >= localCompany?.max_screens}
                                                    >
                                                        <Monitor size={18} /> Vincular Nueva Pantalla
                                                    </button>
                                                    {companyDevices.length > 0 && (
                                                        <button
                                                            onClick={() => unlinkAllDevices(localCompany?.id)}
                                                            className="btn btn-secondary"
                                                            style={{ width: '100%', marginTop: '0.5rem', color: 'var(--error)', borderColor: 'var(--error)' }}
                                                        >
                                                            <Trash2 size={18} /> Desvincular Todo
                                                        </button>
                                                    )}
                                                </div>
                                            </div>
                                            <div className="devices-list" style={{ marginTop: '1.5rem', display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
                                                {companyDevices.length > 0 ? companyDevices.map(d => (
                                                    <div key={d.id} className="glass-card" style={{ display: 'flex', justifyContent: 'space-between', padding: '1rem', background: 'var(--bg-surface)', border: '1px solid var(--border-color)' }}>
                                                        <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                                                            <div style={{ width: 12, height: 12, borderRadius: '50%', background: d.is_online ? '#10b981' : '#64748b', boxShadow: d.is_online ? '0 0 10px rgba(16,185,129,0.5)' : 'none' }}></div>
                                                            <div>
                                                                <div style={{ fontWeight: 'bold' }}>{d.name}</div>
                                                                <div style={{ fontSize: '0.7rem', opacity: 0.5 }}>UUID: {d.uuid}</div>
                                                                {d.last_video_error && (
                                                                    <div style={{ fontSize: '0.72rem', color: '#f59e0b', marginTop: '0.25rem' }}>
                                                                        ⚠ {d.last_video_error}
                                                                    </div>
                                                                )}
                                                            </div>
                                                        </div>
                                                        <span style={{ fontSize: '0.7rem', background: d.is_online ? 'rgba(16, 185, 129, 0.1)' : 'rgba(100, 116, 139, 0.15)', color: d.is_online ? '#10b981' : '#94a3b8', padding: '2px 8px', borderRadius: '4px' }}>
                                                            {d.is_online ? 'Online' : 'Sin señal'}
                                                        </span>
                                                        <div style={{ display: 'flex', gap: '0.5rem', marginLeft: 'auto' }}>
                                                            <Tooltip text="Identificar esta Pantalla">
                                                                <button onClick={() => handlePingTV(d.uuid)} className="action-btn" style={{ background: 'rgba(251, 191, 36, 0.1)', border: 'none', color: '#fbbf24', cursor: 'pointer' }}><Wifi size={16} /></button>
                                                            </Tooltip>
                                                            <button onClick={() => handleRenameClick(d)} className="action-btn edit" style={{ background: 'none', border: 'none', color: 'var(--text-main)', cursor: 'pointer' }}><Edit size={16} /></button>
                                                            <button onClick={() => deleteDevice(d.uuid)} className="action-btn delete" style={{ background: 'none', border: 'none', color: 'var(--error)', cursor: 'pointer' }}><Trash2 size={16} /></button>
                                                        </div>
                                                    </div>
                                                )) : (
                                                    <div style={{ textAlign: 'center', padding: '3rem', background: 'var(--bg-app)', borderRadius: '12px', opacity: 0.5 }}>
                                                        <Monitor size={48} style={{ marginBottom: '1rem' }} />
                                                        <p>Aún no hay pantallas vinculadas.</p>
                                                    </div>
                                                )}
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            );
                        })()}


                        {/* {clientTab === 'management' && (
                            <MenuEditor companyId={localCompany.id} token={token} />
                        )} */}

                        {clientTab === 'sidebar_tab' && (
                            <SidebarEditor
                                company={localCompany}
                                onChange={handleLocalChange}
                                disabled={loading || localCompany?.plan_features?.allow_sidebar === false}
                            />
                        )}

                        {clientTab === 'bottombar_tab' && (
                            <BottomBarEditor
                                company={localCompany}
                                onChange={handleLocalChange}
                                disabled={localCompany?.plan_features?.allow_bottom_bar === false}
                            />
                        )}

                        {clientTab === 'messaging' && (
                            <MessagingSystem
                                company={localCompany}
                                token={token}
                            />
                        )}

                        {clientTab === 'videos' && (
                            <VideoEditor company={localCompany} onChange={handleLocalChange} />
                        )}

                        {clientTab === 'users' && (
                            <ClientUserManagement company={company} token={token} />
                        )}

                        {clientTab === 'helpdesk' && (
                            <Helpdesk token={token} userRole={userRole} />
                        )}

                    </div>
                </div>

                {/* VISUALIZER SIDE (STICKY) */}
                <div style={{ position: 'sticky', top: '1rem', height: 'fit-content', width: '100%' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                        <h2 style={{ fontSize: '1rem', margin: 0, display: 'flex', alignItems: 'center', gap: '0.4rem', color: 'var(--primary-color)' }}>
                            <Monitor size={18} /> Previsualización Real Time
                        </h2>
                        <div style={{ fontSize: '0.65rem', background: 'rgba(16, 185, 129, 0.1)', color: '#10b981', padding: '0.2rem 0.5rem', borderRadius: '20px', fontWeight: 'bold', border: '1px solid rgba(16, 185, 129, 0.2)' }}>VScreenS</div>
                    </div>

                    <div style={{
                        width: '100%',
                        maxWidth: '100%',
                        background: '#0a0a0a',
                        borderRadius: '16px',
                        overflow: 'hidden',
                        boxShadow: '0 25px 50px -12px rgba(0, 0, 0, 0.5)',
                        border: '1px solid rgba(255, 255, 255, 0.05)',
                        display: 'flex',
                        flexDirection: 'column'
                    }}>
                        <div style={{
                            width: '100%',
                            paddingTop: '56.25%', /* 16:9 Aspect Ratio */
                            position: 'relative',
                            background: '#000',
                            overflow: 'hidden'
                        }}>
                            <div style={{
                                position: 'absolute',
                                top: 0,
                                left: 0,
                                height: '200%', /* Double height to simulate scaling down */
                                transform: 'scale(0.5)', /* Scale down to fit 100% width container */
                                transformOrigin: 'top left',
                                width: '200%' /* Double width */
                            }}>
                                <iframe
                                    id="preview-frame"
                                    src={`${TV_URL}/?preview=${localCompany?.id}${localCompany?.preview_token ? `&pt=${encodeURIComponent(localCompany.preview_token)}` : ''}`}
                                    style={{ width: '100%', height: '100%', border: 'none' }}
                                    title="TV Preview"
                                    onLoad={(e) => {
                                        if (localCompany) {
                                            sendToPreview(localCompany);
                                        }
                                    }}
                                />
                            </div>
                        </div>
                        <div style={{ padding: '1.2rem', borderTop: '1px solid rgba(255,255,255,0.05)' }}>
                            <div style={{ background: 'rgba(99, 102, 241, 0.05)', padding: '0.8rem', borderRadius: '12px', fontSize: '0.7rem', marginBottom: '1rem', border: '1px solid rgba(99, 102, 241, 0.1)' }}>
                                <strong>Tip:</strong> Sincronización 1:1 activa. Lo que ves aquí es exactamente lo que se muestra en las pantallas.
                            </div>
                            <button className="btn" style={{ width: '100%', fontSize: '0.75rem', justifyContent: 'center' }} onClick={() => {
                                const pt = localCompany?.preview_token ? `&pt=${encodeURIComponent(localCompany.preview_token)}` : '';
                                window.open(`${TV_URL}/?preview=${localCompany?.id}${pt}`, '_blank');
                            }}><Eye size={14} /> Abrir en Pantalla Completa</button>
                        </div>
                    </div>
                </div>
            </div>

            <Modal isOpen={!!codeModalData} onClose={() => setCodeModalData(null)} title="Vincular Nueva Pantalla">
                {codeModalData && (
                    <div style={{ textAlign: 'center', padding: '1rem' }}>
                        <div style={{ marginBottom: '1rem' }}>
                            <Monitor size={48} color="var(--primary-color)" style={{ opacity: 0.8 }} />
                        </div>
                        <h3 style={{ margin: '0 0 1rem 0' }}>Código de Vinculación</h3>
                        <p style={{ opacity: 0.7, marginBottom: '0.5rem' }}>Ingresa el siguiente código de 6 dígitos en tu TV:</p>
                        <div style={{
                            background: 'rgba(0,0,0,0.3)',
                            padding: '1.5rem',
                            borderRadius: '16px',
                            marginBottom: '1.5rem',
                            border: '2px dashed var(--primary-color)',
                            display: 'inline-block',
                            minWidth: '280px'
                        }}>
                            <div style={{
                                fontSize: '3.5rem',
                                fontWeight: 'bold',
                                letterSpacing: '8px',
                                color: '#10b981',
                                fontFamily: 'monospace',
                                lineHeight: 1
                            }}>
                                {codeModalData.code}
                            </div>
                        </div>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', alignItems: 'center', opacity: 0.7, fontSize: '0.9rem' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                                <Clock size={16} /> Expira en {codeModalData.expires_in_minutes || 10} minutos
                            </div>
                        </div>
                        <button onClick={() => setCodeModalData(null)} className="btn btn-primary" style={{ width: '100%', marginTop: '1.5rem', justifyContent: 'center', padding: '1rem', fontSize: '1rem' }}>
                            Entendido
                        </button>
                    </div>
                )}
            </Modal>

            <ChangePasswordModal isOpen={showChangePassword} token={token} onClose={() => setShowChangePassword(false)} />

            <Modal isOpen={showCompanyModal} onClose={() => setShowCompanyModal(false)} title="Actualizar Perfil de Empresa">
                <CompanyForm company={selectedCompany} onSave={saveCompany} onCancel={() => setShowCompanyModal(false)} isSuperAdmin={view === 'superadmin'} onGenerateCode={generateRegistrationCode} />
            </Modal>

            <Modal isOpen={!!editingDevice} onClose={() => setEditingDevice(null)} title="Renombrar Dispositivo">
                <div style={{ padding: '1rem' }}>
                    <label style={{ display: 'block', marginBottom: '0.5rem' }}>Nuevo Nombre</label>
                    <input
                        type="text"
                        value={renameDeviceName}
                        onChange={e => setRenameDeviceName(e.target.value)}
                        className="form-control"
                        style={{ width: '100%', padding: '0.8rem', marginBottom: '1.5rem', background: 'rgba(255,255,255,0.05)', color: '#fff', border: '1px solid rgba(255,255,255,0.1)' }}
                        autoFocus
                    />
                    <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '1rem' }}>
                        <button onClick={() => setEditingDevice(null)} className="btn btn-secondary">Cancelar</button>
                        <button onClick={handleRenameSubmit} className="btn btn-primary">Guardar Cambios</button>
                    </div>
                </div>
            </Modal>

            <ChatWidget token={token} currentUser={userObj} plan={localCompany?.plan} />

            {/* GLOBAL REPLACEMENT MODALS */}
            {confirmModalData && <Modal isOpen={!!confirmModalData} onClose={() => setConfirmModalData(null)} title={confirmModalData.title || "Confirmación"}>
                <div style={{ textAlign: 'center', padding: '1rem' }}>
                    <p style={{ fontSize: '1.1rem', marginBottom: '1.5rem', color: 'var(--text-main)' }}>{confirmModalData.message}</p>
                    <div style={{ display: 'flex', gap: '1rem', justifyContent: 'center' }}>
                        <button onClick={() => setConfirmModalData(null)} className="btn btn-secondary" style={{ flex: 1 }}>{confirmModalData.cancelText || "Cancelar"}</button>
                        <button onClick={() => { if (confirmModalData.onConfirm) confirmModalData.onConfirm(); setConfirmModalData(null); }} className={`btn btn-${confirmModalData.type === 'danger' ? 'danger' : 'primary'}`} style={{ flex: 1 }}>{confirmModalData.confirmText || "Confirmar"}</button>
                    </div>
                </div>
            </Modal>}
            {alertModalData && <Modal isOpen={!!alertModalData} onClose={() => setAlertModalData(null)} title={alertModalData.title || "Aviso"}>
                <div style={{ textAlign: 'center', padding: '1rem' }}>
                    <div style={{ marginBottom: '1rem' }}>{alertModalData.type === 'error' ? <XCircle size={40} color="var(--error)" /> : <CheckCircle size={40} color="var(--success)" />}</div>
                    <p style={{ fontSize: '1.1rem', marginBottom: '1.5rem', color: 'var(--text-main)' }}>{alertModalData.message}</p>
                    <button onClick={() => setAlertModalData(null)} className="btn btn-primary" style={{ width: '100%' }}>Aceptar</button>
                </div>
            </Modal>}
        </div>
    );
}

// --- SUB-COMPONENTS ---

const OperatorView = ({ company, token, onLogout }) => {
    const [youtubeUrl, setYoutubeUrl] = useState(company?.priority_content_url || '');
    const [loading, setLoading] = useState(false);

    useEffect(() => {
        if (company) setYoutubeUrl(company.priority_content_url || '');
    }, [company]);

    const handleSave = async () => {
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/companies/${company.id}`, {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ priority_content_url: youtubeUrl })
            });
            if (res.ok) alert("URL Actualizada Correctamente");
            else alert("Error al guardar");
        } catch (e) { alert("Error de conexión"); }
        finally { setLoading(false); }
    };

    return (
        <div className="dashboard-container">
            <header className="dash-header">
                <div><h1>Panel de Operador</h1><p>{company?.name}</p></div>
                <button onClick={onLogout} className="btn"><LogOut size={18} /></button>
            </header>
            <div className="glass-card" style={{ maxWidth: '800px', margin: '2rem auto' }}>
                <h3>Gestión de Contenido TV</h3>
                <div style={{ margin: '1.5rem 0' }}>
                    <div style={{ display: 'flex', gap: '1rem', alignItems: 'center' }}>
                        <YouTubeInput
                            label="URL de YouTube / Contenido Prioritario"
                            value={youtubeUrl}
                            onChange={setYoutubeUrl}
                            placeholder="https://youtube.com/..."
                            style={{ flex: 1 }}
                        />
                        <button onClick={handleSave} className="btn btn-primary" disabled={loading}>{loading ? 'Guardando...' : 'Guardar'}</button>
                    </div>
                </div>
                <div style={{ marginTop: '2rem', borderTop: '1px solid var(--border-color)', paddingTop: '1rem' }}>
                    <h4>Previsualización TV</h4>
                    <iframe
                        src={`${TV_URL}/?preview=${company?.id}${company?.preview_token ? `&pt=${encodeURIComponent(company.preview_token)}` : ''}`}
                        style={{ width: '100%', height: '400px', border: 'none', borderRadius: '12px', background: '#000' }}
                        title="TV Preview"
                    />
                </div>
            </div>
        </div>
    );
};

const ClientUserManagement = ({ company, token }) => {
    const [users, setUsers] = useState([]);
    const [password, setPassword] = useState('');
    const [selectedUser, setSelectedUser] = useState(null);

    useEffect(() => {
        fetch(`${API_BASE}/admin/users/`, { headers: { 'Authorization': `Bearer ${token}` } })
            .then(res => res.json())
            .then(data => setUsers(Array.isArray(data) ? data : []))
            .catch(e => console.error(e));
    }, [token]);

    const handleUpdatePass = async () => {
        if (!password) return;
        try {
            const res = await fetch(`${API_BASE}/admin/users/${selectedUser.id}/password`, {
                method: 'PATCH',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ password })
            });
            if (res.ok) { alert("Contraseña actualizada"); setPassword(''); setSelectedUser(null); }
            else alert("Error al actualizar");
        } catch (e) { alert("Error"); }
    };

    return (
        <div className="glass-card">
            <h3>Gestión de Operadores</h3>
            <table className="admin-table">
                <thead><tr><th>Usuario (Email)</th><th>Rol</th><th>Acción</th></tr></thead>
                <tbody>
                    {users.filter(u => u.role === 'operador_empresa').map(u => (
                        <tr key={u.id}>
                            <td>{u.username}</td>
                            <td>Operador</td>
                            <td>
                                <button className="btn" onClick={() => setSelectedUser(u)}><Key size={14} /> Cambiar Clave</button>
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
            {selectedUser && (
                <div className="modal-overlay">
                    <div className="modal-content">
                        <h3>Nueva Clave para {selectedUser.username}</h3>
                        <input type="password" value={password} onChange={e => setPassword(e.target.value)} placeholder="Nueva contraseña" />
                        <div style={{ marginTop: '1rem', display: 'flex', gap: '1rem' }}>
                            <button onClick={handleUpdatePass} className="btn btn-primary">Guardar</button>
                            <button onClick={() => setSelectedUser(null)} className="btn">Cancelar</button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

// --- SUB-COMPONENTS ---

const ThemeSwitch = ({ theme, toggle }) => (
    <div className="theme-switch-container" onClick={toggle} title={`Cambiar a modo ${theme === 'dark' ? 'claro' : 'oscuro'}`}>
        <div className={`theme-switch-track ${theme}`}>
            <div className="theme-switch-handle">
                {theme === 'dark' ? <Moon size={12} fill="currentColor" /> : <Sun size={12} fill="currentColor" />}
            </div>
        </div>
        <span style={{ fontSize: '0.7rem', fontWeight: '600', opacity: 0.8, textTransform: 'uppercase', letterSpacing: '0.5px' }}>
            {theme === 'dark' ? 'Modo Oscuro' : 'Modo Claro'}
        </span>
    </div>
);

const BrandingEditor = ({ company, onChange }) => {
    const ds = company?.design_settings || {};
    const update = (k, v) => onChange({ design_settings: { ...ds, [k]: v } });
    const [themes, setThemes] = useState([]);

    useEffect(() => {
        fetch(`${API_BASE}/themes`)
            .then(r => r.ok ? r.json() : [])
            .then(list => { if (Array.isArray(list) && list.length) setThemes(list); })
            .catch(() => {});
    }, []);

    const handleThemeSelect = (code) => {
        const found = themes.find(t => t.code === code);
        if (found) {
            onChange({
                design_settings: {
                    ...ds,
                    theme_preset: found.code,
                    primary_color: found.primary_color || ds.primary_color,
                    secondary_color: found.secondary_color || ds.secondary_color,
                    accent_color: found.accent_color || ds.accent_color,
                    sidebar_bg: found.sidebar_bg || ds.sidebar_bg,
                    sidebar_text: found.sidebar_text || ds.sidebar_text,
                    bottom_bar_bg: found.bottom_bar_bg || ds.bottom_bar_bg,
                    bottom_bar_text: found.bottom_bar_text || ds.bottom_bar_text,
                    sidebar_bg_image: found.sidebar_bg_image || '',
                    bottom_bar_bg_image: found.bottom_bar_bg_image || ''
                }
            });
        } else {
            update('theme_preset', code);
        }
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <SectionGuide
                title="Guía de Diseño y Marca"
                text="Personaliza el tema visual (Navidad, Año Nuevo, etc.), tipografía del nombre comercial, margen de seguridad para evitar cortes en televisores y qué indicadores aparecen sobre el video."
            />
            <div>
                <label style={{ fontSize: '0.75rem' }}>
                    Tema Visual / Motivo Alegórico
                    <FieldHelp text="Aplica automáticamente colores, texturas y ambientación temática en las barras lateral e inferior de tus pantallas." />
                </label>
                <select value={ds.theme_preset || 'default'} onChange={e => handleThemeSelect(e.target.value)}>
                    {themes.length > 0 ? themes.map(t => (
                        <option key={t.code} value={t.code}>{t.name}</option>
                    )) : (
                        <>
                            <option value="default">VScreenS Clásico</option>
                            <option value="christmas">🎄 Navidad</option>
                            <option value="new_year">🎆 Año Nuevo / Nochevieja</option>
                            <option value="carnival">🎭 Carnavales</option>
                            <option value="easter">✝️ Semana Santa</option>
                            <option value="valentine">❤️ San Valentín</option>
                            <option value="halloween">🎃 Halloween</option>
                            <option value="black_friday">🏷️ Black Friday / Ofertas</option>
                            <option value="cafe_wood">☕ Madera / Café Artesanal</option>
                            <option value="marble_luxury">✨ Mármol / Lujo</option>
                            <option value="neon_tech">⚡ Neón / Tecnológico</option>
                        </>
                    )}
                </select>
            </div>
            <div className="grid-2">
                <div>
                    <label style={{ fontSize: '0.75rem' }}>
                        Fuente del Título
                        <FieldHelp text="Tipografía usada para el nombre comercial en la barra lateral del TV." />
                    </label>
                    <select value={ds.name_font || 'inherit'} onChange={e => update('name_font', e.target.value)}>
                        <option value="inherit">Inherit</option>
                        <option value="'Inter', sans-serif">Inter</option>
                        <option value="'Roboto', sans-serif">Roboto</option>
                        <option value="'Outfit', sans-serif">Outfit</option>
                        <option value="serif">Serif</option>
                        <option value="monospace">Monospace</option>
                    </select>
                </div>
                <div>
                    <label style={{ fontSize: '0.75rem' }}>
                        Color del Título
                        <FieldHelp text="Color principal del nombre comercial en la cabecera lateral." />
                    </label>
                    <input type="color" value={ds.name_color || '#ffffff'} onChange={e => update('name_color', e.target.value)} />
                </div>
            </div>
            <div className="grid-2">
                <div>
                    <label style={{ fontSize: '0.75rem' }}>Tamaño ({ds.name_size || '1.2rem'})</label>
                    <input type="range" min="0.8" max="4" step="0.1" value={parseFloat(ds.name_size) || 1.2} onChange={e => update('name_size', `${e.target.value}rem`)} />
                </div>
                <div>
                    <label>Margen de Seguridad / Overscan (%) <Tooltip text="Aumente si el contenido se corta en los bordes del televisor físico." /></label>
                    <input type="range" min="0" max="10" step="0.5" value={ds.safety_margin !== undefined ? ds.safety_margin : 2} onChange={e => update('safety_margin', parseFloat(e.target.value))} />
                </div>
                <div>
                    <label style={{ fontSize: '0.75rem' }}>Grosor</label>
                    <select value={ds.name_weight || 'bold'} onChange={e => update('name_weight', e.target.value)}>
                        <option value="normal">Normal</option>
                        <option value="bold">Bold (Negrita)</option>
                        <option value="900">Black (Grueso)</option>
                    </select>
                </div>
            </div>
            <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '0.8rem', marginTop: '0.2rem' }}>
                <label style={{ fontSize: '0.78rem', fontWeight: 700, display: 'block', marginBottom: '0.5rem' }}>Elementos sobre Área de Video</label>
                <div className="grid-2" style={{ gap: '0.5rem' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_live_badge !== false} onChange={e => update('show_live_badge', e.target.checked)} />
                        Badge EN VIVO
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_topbar_date !== false} onChange={e => update('show_topbar_date', e.target.checked)} />
                        Fecha en Video
                    </label>
                </div>
            </div>
        </div>
    );
};

const CompanyForm = ({ company, isSuperAdmin, activeUsers, activeDevices, onSave, onCancel, onChange, onGenerateCode }) => {
    const [formData, setFormData] = useState({
        name: '', username: '', password: '', max_screens: 2, is_active: true,
        valid_until: '', client_editable_fields: 'name,layout_type,logo_url,sidebar_content,bottom_bar_content,pause_duration',
        priority_content_url: '', video_source: 'youtube', filler_keywords: 'nature, food', google_drive_link: '',
        plan: 'free',
        design_settings: { name_font: 'inherit', name_color: '#ffffff', name_size: '1.2rem', name_weight: 'bold' }
    });

    useEffect(() => {
        if (company) {
            const formattedDate = company.valid_until ? new Date(company.valid_until).toISOString().split('T')[0] : '';
            setFormData({ ...company, valid_until: formattedDate });
        }
    }, [company]);

    const isPermitted = (field) => (formData.client_editable_fields || '').split(',').includes(field);
    const togglePermission = (field) => {
        const perms = (formData.client_editable_fields || '').split(',').filter(p => p !== '');
        const newPerms = perms.includes(field) ? perms.filter(p => p !== field) : [...perms, field];
        setFormData({ ...formData, client_editable_fields: newPerms.join(',') });
    };

    useEffect(() => {
        if (onChange) onChange(formData);
    }, [formData]);

    const updateDesign = (updates) => {
        setFormData(prev => ({
            ...prev,
            ...updates,
            design_settings: { ...(prev.design_settings || {}), ...(updates.design_settings || {}) }
        }));
    };

    const handleSubmit = (e) => {
        e.preventDefault();
        onSave(formData);
    };

    return (
        <form onSubmit={handleSubmit} className="company-form-full">
            <div className="form-header">
                <div>
                    <h2 style={{ fontSize: '1.5rem', fontWeight: 'bold' }}>{company ? 'Actualizar Empresa' : 'Configurar Nueva Empresa'}</h2>
                    <p style={{ opacity: 0.6 }}>{company ? `Editando configuración para ${company.name}` : 'Complete los datos para registrar un nuevo cliente'}</p>
                </div>
                <div style={{ display: 'flex', gap: '0.8rem' }}>
                    <button type="button" onClick={onCancel} className="btn">Cerrar</button>
                    <button type="submit" className="btn btn-primary" style={{ padding: '0.6rem 1.5rem' }}>{company ? 'Actualizar cambios' : 'Finalizar Registro'}</button>
                </div>
            </div>

            <div className="form-sections-grid">
                <div className="form-main-content">
                    <section className="form-section">
                        <div className="section-title"><Building size={18} /> Información Comercial y Contacto</div>
                        <div className="section-fields">
                            <div className="field-group">
                                <label>Nombre Comercial</label>
                                <input value={formData.name} onChange={e => setFormData({ ...formData, name: e.target.value })} required placeholder="Ej: VScreenS C.A." />
                            </div>
                            <div className="field-group">
                                <label>RIF / Documento</label>
                                <input value={formData.rif || ''} onChange={e => setFormData({ ...formData, rif: e.target.value })} placeholder="J-12345678-9" />
                            </div>
                            <div className="field-group">
                                <label>Email Público</label>
                                <input value={formData.email || ''} onChange={e => setFormData({ ...formData, email: e.target.value })} placeholder="contacto@empresa.com" />
                            </div>
                            <div className="field-group">
                                <label>Teléfono Principal</label>
                                <input value={formData.phone || ''} onChange={e => setFormData({ ...formData, phone: e.target.value })} placeholder="+58..." />
                            </div>
                            <div className="field-group">
                                <label>WhatsApp</label>
                                <input value={formData.whatsapp || ''} onChange={e => setFormData({ ...formData, whatsapp: e.target.value })} />
                            </div>
                            <div className="field-group">
                                <label>Instagram</label>
                                <input value={formData.instagram || ''} onChange={e => setFormData({ ...formData, instagram: e.target.value })} />
                            </div>
                            <div className="field-group">
                                <label>Facebook</label>
                                <input value={formData.facebook || ''} onChange={e => setFormData({ ...formData, facebook: e.target.value })} />
                            </div>
                            <div className="field-group">
                                <label>TikTok</label>
                                <input value={formData.tiktok || ''} onChange={e => setFormData({ ...formData, tiktok: e.target.value })} />
                            </div>
                            <div className="field-group full">
                                <label>Dirección</label>
                                <textarea value={formData.address || ''} onChange={e => setFormData({ ...formData, address: e.target.value })} rows={2}></textarea>
                            </div>
                        </div>
                    </section>

                    <section className="form-section">
                        <div className="section-title"><Palette size={18} /> Apariencia y Branding Avanzado</div>
                        <BrandingEditor company={formData} onChange={updateDesign} />
                        <div className="field-group full" style={{ marginTop: '1.5rem' }}>
                            <label>URL del Logo (Opcional)</label>
                            <input value={formData.logo_url || ''} onChange={e => setFormData({ ...formData, logo_url: e.target.value })} placeholder="https://..." />
                        </div>
                    </section>

                    {/* <section className="form-section">
                        <div className="section-title"><PlaySquare size={18} /> Videos y Contenido (YouTube)</div>
                        <p style={{ fontSize: '0.7rem', opacity: 0.7, marginBottom: '1rem' }}>Gestiona la lista de reproducción de la TV. Asigna hasta 3 URLs de YouTube.</p>
                        <VideoEditor
                            company={formData}
                            onChange={(updates) => setFormData(prev => ({ ...prev, ...updates }))}
                        />
                    </section> */}
                </div>

                <div className="form-sidebar-content">
                    <section className="form-section accent">
                        {/* ACTIVE USERS SECTION (New) */}
                        {isSuperAdmin && activeUsers && (
                            <div style={{ marginBottom: '2rem', borderBottom: '1px solid var(--border-color)', paddingBottom: '1rem' }}>
                                <div className="section-title"><Users size={18} /> Usuarios Activos</div>
                                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginTop: '0.8rem' }}>
                                    {activeUsers.length > 0 ? activeUsers.map(u => (
                                        <div key={u.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '0.8rem', padding: '0.5rem', background: 'rgba(255,255,255,0.05)', borderRadius: '6px' }}>
                                            <div style={{ display: 'flex', flexDirection: 'column' }}>
                                                <span style={{ fontWeight: '600' }}>{u.username}</span>
                                                <span className={`badge-role ${u.role}`} style={{ fontSize: '0.6rem', width: 'fit-content' }}>
                                                    {u.role === 'admin_empresa' && 'Admin'}
                                                    {u.role === 'operador_empresa' && 'Operador'}
                                                    {u.role === 'user_basic' && 'Básico'}
                                                </span>
                                            </div>
                                            <div style={{ width: 8, height: 8, borderRadius: '50%', background: '#10b981' }}></div>
                                        </div>
                                    )) : <p style={{ opacity: 0.5, fontStyle: 'italic', fontSize: '0.8rem' }}>Sin usuarios asignados</p>}
                                </div>
                            </div>
                        )}

                        <div className="section-title"><ShieldCheck size={18} /> Membresía y Plan</div>
                        <div className="section-fields" style={{ gridTemplateColumns: '1fr' }}>
                            <div className="field-group">
                                <label>Nivel de Plan (Membresía)</label>
                                <select
                                    value={formData.plan?.toLowerCase() || 'free'}
                                    onChange={e => {
                                        const p = e.target.value;
                                        const limits = { free: 2, basic: 5, plus: 10, ultra: 20 };
                                        setFormData(prev => ({ ...prev, plan: p, max_screens: limits[p] }));
                                    }}
                                    style={{ border: '2px solid var(--primary-color)', fontWeight: 'bold' }}
                                >
                                    <option value="free">GRATUITO (2 TVs)</option>
                                    <option value="basic">BÁSICO (5 TVs)</option>
                                    <option value="plus">PLUS (10 TVs)</option>
                                    <option value="ultra">ULTRA (20 TVs)</option>
                                </select>
                            </div>
                            <div className="field-group">
                                <label>Pantallas Máximas (Manual)</label>
                                <input type="number" value={formData.max_screens} onChange={e => setFormData({ ...formData, max_screens: parseInt(e.target.value) })} required min="1" />
                            </div>

                            {/* DEVICE MANAGEMENT IN SIDEBAR (New) */}
                            {isSuperAdmin && activeDevices && company && (
                                <div style={{ marginTop: '1rem', padding: '1rem', background: 'rgba(0,0,0,0.2)', borderRadius: '8px' }}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
                                        <label style={{ margin: 0, fontSize: '0.75rem' }}>Dispositivos ({activeDevices.length}/{formData.max_screens})</label>
                                        <button
                                            type="button"
                                            className="btn btn-primary"
                                            style={{ fontSize: '0.7rem', padding: '0.3rem 0.6rem' }}
                                            onClick={() => {
                                                if (activeDevices.length >= formData.max_screens) {
                                                    alert(`Límite de pantallas alcanzado para el plan ${formData.plan} (${formData.max_screens} max). Actualice el plan para vincular más.`);
                                                    return;
                                                }
                                                if (onGenerateCode) onGenerateCode(formData.id);
                                            }}
                                        >
                                            + Vincular
                                        </button>
                                    </div>
                                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.3rem' }}>
                                        {activeDevices.map(d => (
                                            <div key={d.uuid} style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.75rem', padding: '4px', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                                                <span>{d.name}</span>
                                                <button type="button" style={{ color: '#ef4444', background: 'none', border: 'none', cursor: 'pointer' }} title="Desvincular">X</button>
                                            </div>
                                        ))}
                                    </div>
                                </div>
                            )}

                            <div className="field-group">
                                <label>Fecha Vencimiento</label>
                                <input type="date" value={formData.valid_until} onChange={e => setFormData({ ...formData, valid_until: e.target.value })} />
                            </div>
                            <div className="field-group full">
                                <label>Estado del Servicio</label>
                                <div className="toggle-container" onClick={() => setFormData({ ...formData, is_active: !formData.is_active })}>
                                    <div className={`toggle-switch ${formData.is_active ? 'on' : 'off'}`}></div>
                                    <span style={{ fontSize: '0.8rem', fontWeight: 'bold' }}>{formData.is_active ? 'ACTIVO' : 'SUSPENDIDO'}</span>
                                </div>
                            </div>
                        </div>

                        {!company && (
                            <div className="auth-setup">
                                <h4 style={{ fontSize: '0.75rem', marginBottom: '0.8rem', opacity: 0.8, textTransform: 'uppercase' }}>Credenciales de Acceso</h4>
                                <div className="field-group full">
                                    <label>Usuario Maestro</label>
                                    <div className="input-with-icon">
                                        <Users size={14} />
                                        <input value={formData.username} onChange={e => setFormData({ ...formData, username: e.target.value })} required placeholder="usuario_admin" />
                                    </div>
                                </div>
                                <div className="field-group full">
                                    <label>Contraseña Inicial</label>
                                    <div className="input-with-icon">
                                        <Lock size={14} />
                                        <input type="password" value={formData.password} onChange={e => setFormData({ ...formData, password: e.target.value })} required placeholder="********" />
                                    </div>
                                </div>
                            </div>
                        )}
                    </section>

                    <section className="form-section permissions">
                        <div className="section-title"><Lock size={18} /> Permisos Editables</div>
                        <p style={{ fontSize: '0.7rem', marginBottom: '1rem', opacity: 0.7 }}>Define qué secciones podrá modificar el cliente.</p>
                        <div className="permissions-list">
                            {[
                                { id: 'name', label: 'Nombre Social' },
                                { id: 'rif', label: 'RIF / Documento' },
                                { id: 'address', label: 'Dirección' },
                                { id: 'phone', label: 'Teléfono' },
                                { id: 'whatsapp', label: 'WhatsApp' },
                                { id: 'instagram', label: 'Instagram' },
                                { id: 'facebook', label: 'Facebook' },
                                { id: 'tiktok', label: 'TikTok' },
                                { id: 'email', label: 'Email' },
                                { id: 'layout_type', label: 'Diseño Pantalla' },
                                { id: 'logo_url', label: 'Marca / Logo' },
                                { id: 'sidebar_content', label: 'Barra Lateral' },
                                { id: 'bottom_bar_content', label: 'Barra Inferior' },
                                { id: 'pause_duration', label: 'Tiempos Rotación' },
                                { id: 'google_drive_link', label: 'Videos Propios' }
                            ].map(f => (
                                <div key={f.id} onClick={() => togglePermission(f.id)} className={`permission-item ${isPermitted(f.id) ? 'active' : ''}`}>
                                    {isPermitted(f.id) ? <Check size={12} strokeWidth={3} /> : <X size={12} strokeWidth={3} />}
                                    {f.label}
                                </div>
                            ))}
                        </div>
                    </section>
                </div>
            </div >
        </form >
    );
};

const SeoPanel = ({ token }) => {
    const [data, setData] = useState(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        fetch(`${API_BASE}/admin/analytics/dashboard`, {
            headers: { 'Authorization': `Bearer ${token}` }
        })
            .then(res => res.json())
            .then(d => {
                setData(d);
                setLoading(false);
            })
            .catch(err => {
                console.error("Error loading analytics:", err);
                setLoading(false);
            });
    }, [token]);

    if (loading) return <div style={{ textAlign: 'center', padding: '2rem' }}>Cargando analítica...</div>;
    if (!data) return <div style={{ textAlign: 'center', padding: '2rem' }}>Sin datos disponibles.</div>;

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>
            <div className="stats-grid">
                <div className="stat-card">
                    <div className="value">{data.total_visits || 0}</div>
                    <div className="label">Visitas Totales</div>
                </div>
                <div className="stat-card">
                    <div className="value" style={{ color: '#10b981' }}>{data.visits_today || 0}</div>
                    <div className="label">Hoy</div>
                </div>
                <div className="stat-card">
                    <div className="value" style={{ color: '#6366f1' }}>{data.unique_today || 0}</div>
                    <div className="label">Visitantes Unicos (Hoy)</div>
                </div>
            </div>

            <div className="grid-2">
                <div className="glass-card" style={{ background: 'rgba(255,255,255,0.02)', padding: '1.5rem' }}>
                    <h3 style={{ fontSize: '0.9rem', marginBottom: '1rem', opacity: 0.8 }}>Top Fuentes (Referrers)</h3>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
                        {Object.entries(data.referrers || {}).slice(0, 5).map(([ref, count]) => (
                            <div key={ref} style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.85rem' }}>
                                <span style={{ opacity: 0.7, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '180px' }}>{ref === "directo" ? "Directo / Desconocido" : ref}</span>
                                <span style={{ fontWeight: 'bold' }}>{count}</span>
                            </div>
                        ))}
                        {Object.keys(data.referrers || {}).length === 0 && <p style={{ fontSize: '0.8rem', opacity: 0.5 }}>No hay datos suficientes.</p>}
                    </div>
                </div>

                <div className="glass-card" style={{ background: 'rgba(255,255,255,0.02)', padding: '1.5rem' }}>
                    <h3 style={{ fontSize: '0.9rem', marginBottom: '1rem', opacity: 0.8 }}>Distribución de Dispositivos</h3>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                        {['mobile', 'desktop', 'tablet'].map(type => {
                            const label = type === 'mobile' ? '📱 Móvil' : type === 'desktop' ? '💻 Escritorio' : '📟 Tablet';
                            const count = data.devices?.[type] || 0;
                            const total = Object.values(data.devices || {}).reduce((a, b) => a + b, 0) || 1;
                            const pct = Math.round((count / total) * 100);
                            if (count === 0 && type !== 'desktop') return null;
                            return (
                                <div key={type}>
                                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.85rem', marginBottom: '0.4rem' }}>
                                        <span>{label}</span>
                                        <span>{pct}% ({count})</span>
                                    </div>
                                    <div style={{ width: '100%', height: '6px', background: 'rgba(255,255,255,0.05)', borderRadius: '10px', overflow: 'hidden' }}>
                                        <div style={{ width: `${pct}%`, height: '100%', background: type === 'mobile' ? '#f43f5e' : '#10b981', borderRadius: '10px' }}></div>
                                    </div>
                                </div>
                            );
                        })}
                    </div>
                </div>
            </div>

            <div className="glass-card" style={{ background: 'rgba(255,255,255,0.02)', padding: '1.5rem' }}>
                <h3 style={{ fontSize: '0.9rem', marginBottom: '1rem', opacity: 0.8 }}>Páginas más Visitadas</h3>
                <div className="table-responsive">
                    <table style={{ width: '100%', fontSize: '0.85rem', borderCollapse: 'collapse' }}>
                        <thead>
                            <tr style={{ borderBottom: '1px solid rgba(255,255,255,0.1)', textAlign: 'left' }}>
                                <th style={{ padding: '0.8rem 0' }}>Ruta (Path)</th>
                                <th style={{ padding: '0.8rem 0', textAlign: 'right' }}>Vistas</th>
                            </tr>
                        </thead>
                        <tbody>
                            {Object.entries(data.top_pages || {}).slice(0, 10).map(([page, count]) => (
                                <tr key={page} style={{ borderBottom: '1px solid rgba(255,255,255,0.03)' }}>
                                    <td style={{ padding: '0.8rem 0', fontFamily: 'monospace', opacity: 0.8 }}>{page}</td>
                                    <td style={{ padding: '0.8rem 0', textAlign: 'right', fontWeight: 'bold' }}>{count}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    );
};

const EcosystemDashboard = ({ token }) => {
    const [data, setData] = useState(null);
    useEffect(() => {
        fetch(`${API_BASE}/admin/crm/ecosystem-status`, { headers: { 'Authorization': `Bearer ${token}` } })
            .then(res => res.json()).then(setData);
    }, [token]);

    if (!data) return <div>Cargando estatus global...</div>;

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            <div className="stats-grid">
                <div className="stat-card">
                    <div className="value">{data.companies.active} / {data.companies.total}</div>
                    <div className="label">Empresas Activas</div>
                </div>
                <div className="stat-card">
                    <div className="value" style={{ color: '#10b981' }}>${data.revenue.last_30_days}</div>
                    <div className="label">Revenue (30d)</div>
                </div>
                <div className="stat-card">
                    <div className="value" style={{ color: '#fbbf24' }}>{data.tech.total_screens}</div>
                    <div className="label">Pantallas en Red</div>
                </div>
            </div>

            <div className="grid-2">
                <div className="glass-card" style={{ background: 'rgba(0,0,0,0.2)' }}>
                    <h3 style={{ fontSize: '0.9rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Calendar size={16} /> Próximas Actividades</h3>
                    {data.next_activities.map((a, i) => (
                        <div key={i} style={{ padding: '0.5rem 0', borderBottom: '1px solid rgba(255,255,255,0.05)', display: 'flex', justifyContent: 'space-between', fontSize: '0.85rem' }}>
                            <span>{a.title}</span>
                            <span style={{ opacity: 0.6 }}>{new Date(a.date).toLocaleDateString()}</span>
                        </div>
                    ))}
                </div>
                <div className="glass-card" style={{ background: 'rgba(0,0,0,0.2)' }}>
                    <h3 style={{ fontSize: '0.9rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><ShieldCheck size={16} /> Salud del Sistema</h3>
                    <div style={{ fontSize: '0.85rem', opacity: 0.8 }}>
                        <p>✅ Backend: Operativo</p>
                        <p>✅ Base de Datos: Sincronizada</p>
                        <p>✅ Backups: {data.backup_status}</p>
                    </div>
                </div>
            </div>
        </div>
    );
};

const MaintenancePanel = ({ token }) => {
    const [tables, setTables] = useState([]);
    const [selectedTable, setSelectedTable] = useState(null);
    const [tableData, setTableData] = useState([]);
    const [sqlQuery, setSqlQuery] = useState('');
    const [sqlResult, setSqlResult] = useState(null);
    const [loading, setLoading] = useState(false);
    const [tableFilter, setTableFilter] = useState('');
    const [rowLimit, setRowLimit] = useState(50);
    const [editingRow, setEditingRow] = useState(null);

    const tableNameOf = (t) => (t && typeof t === 'object') ? (t.model || t.name || '') : String(t || '');

    const fetchTables = async () => {
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/admin/maintenance/tables`, {
                headers: { 'Authorization': `Bearer ${token}` }
            });
            const data = await res.json();
            setTables(data.tables || []);
        } catch (e) { console.error(e); }
        finally { setLoading(false); }
    };

    const fetchTableData = async (tableName, limitOverride = null) => {
        const targetTableName = tableName || selectedTable;
        if (!targetTableName) return;

        setSelectedTable(targetTableName);
        setLoading(true);
        const limit = limitOverride || rowLimit;
        try {
            const res = await fetch(`${API_BASE}/admin/maintenance/table/${targetTableName}?limit=${limit}`, {
                headers: { 'Authorization': `Bearer ${token}` }
            });
            const data = await res.json();
            setTableData(data.data || []);
        } catch (e) { console.error(e); }
        finally { setLoading(false); }
    };

    const deleteRow = async (row) => {
        if (!row.id) { alert('No se puede borrar: esta tabla no tiene columna "id"'); return; }
        if (!confirm(`¿Estás seguro de eliminar el registro ID: ${row.id} de la tabla ${selectedTable}?`)) return;

        try {
            const res = await fetch(`${API_BASE}/admin/maintenance/table/${selectedTable}/${row.id}`, {
                method: 'DELETE',
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (res.ok) {
                alert('Registro eliminado');
                fetchTableData();
            } else {
                const d = await res.json();
                alert('Error: ' + d.detail);
            }
        } catch (e) { alert('Error de conexión'); }
    };

    const saveRow = async () => {
        if (!editingRow || !editingRow.id) return;
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/admin/maintenance/table/${selectedTable}/${editingRow.id}`, {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify(editingRow)
            });
            if (res.ok) {
                alert('Registro actualizado');
                setEditingRow(null);
                fetchTableData();
            } else {
                const d = await res.json();
                alert('Error: ' + d.detail);
            }
        } catch (e) { alert('Error de conexión'); }
        finally { setLoading(false); }
    };

    const executeSql = async () => {
        if (!sqlQuery.trim()) return;
        if (sqlQuery.toUpperCase().includes('DELETE') || sqlQuery.toUpperCase().includes('DROP') || sqlQuery.toUpperCase().includes('UPDATE')) {
            if (!confirm('⚠️ ESTA ACCIÓN ES DESTRUCTIVA. ¿Estás seguro de ejecutar este SQL?')) return;
        }
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/admin/maintenance/execute-sql`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ sql: sqlQuery })
            });
            const data = await res.json();
            setSqlResult(data);
            if (data.status === 'success') {
                alert('SQL Ejecutado correctamente');
                fetchTables();
            } else {
                alert('Error en SQL: ' + data.detail);
            }
        } catch (e) { alert('Error de conexión'); }
        finally { setLoading(false); }
    };

    const cleanupDB = async () => {
        if (!confirm('🚨 ATENCIÓN: Se borrarán TODOS los dispositivos, códigos y usos de plan gratuitos. ¿Continuar?')) return;
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/admin/maintenance/db-cleanup`, {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (res.ok) {
                alert('✅ Base de datos limpiada correctamente. Los TVs pedirán vinculación de nuevo.');
                fetchTables();
            }
        } catch (e) { alert('Error'); }
        finally { setLoading(false); }
    };

    const triggerBackup = async () => {
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/admin/maintenance/backup`, {
                method: 'POST',
                headers: { 'Authorization': `Bearer ${token}` }
            });
            const data = await res.json();
            alert(data.message || 'Respaldo iniciado');
        } catch (e) { alert('Error'); }
        finally { setLoading(false); }
    };

    useEffect(() => { fetchTables(); }, [token]);

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>
            <div className="grid-2" style={{ gridTemplateColumns: '1fr 2fr' }}>
                <section className="glass-card" style={{ padding: '1.5rem', height: 'fit-content' }}>
                    <h3 style={{ fontSize: '1rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Database size={18} /> Tablas</h3>
                    <div style={{ position: 'relative', marginBottom: '1rem' }}>
                        <Search size={14} style={{ position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', opacity: 0.5 }} />
                        <input
                            type="text"
                            placeholder="Buscar tabla..."
                            value={tableFilter}
                            onChange={e => setTableFilter(e.target.value)}
                            style={{ paddingLeft: '2.2rem', marginBottom: 0, fontSize: '0.8rem' }}
                        />
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '5px', maxHeight: '400px', overflowY: 'auto', paddingRight: '5px' }}>
                        {tables.length === 0 ? (
                            <div style={{ padding: '2rem', textAlign: 'center', opacity: 0.5, fontSize: '0.8rem' }}>
                                <AlertCircle size={24} style={{ marginBottom: '0.5rem' }} />
                                <p>No se encontraron tablas o cargando...</p>
                                <button onClick={fetchTables} className="btn btn-primary" style={{ marginTop: '1rem', width: '100%' }}>Reintentar</button>
                            </div>
                        ) : (
                            tables.filter(t => tableNameOf(t).toLowerCase().includes(tableFilter.toLowerCase())).map(t => {
                                const name = tableNameOf(t);
                                return (
                                    <button
                                        key={name}
                                        onClick={() => fetchTableData(name)}
                                        className={`btn ${selectedTable === name ? 'btn-primary' : ''}`}
                                        style={{ textAlign: 'left', fontSize: '0.8rem', padding: '0.6rem', justifyContent: 'flex-start' }}
                                    >
                                        {name}
                                    </button>
                                );
                            })
                        )}
                    </div>
                    <div style={{ marginTop: '2rem', display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                        <button onClick={cleanupDB} className="btn" style={{ background: 'rgba(239, 68, 68, 0.1)', color: '#ef4444', borderColor: '#ef4444', width: '100%' }}>
                            <RotateCcw size={16} /> Limpiar Registros TVs
                        </button>
                        <button onClick={triggerBackup} className="btn" style={{ width: '100%' }}>
                            <HardDrive size={16} /> Respaldar Base Datos
                        </button>
                    </div>
                </section>

                <section className="glass-card" style={{ padding: '1.5rem' }}>
                    {selectedTable ? (
                        <>
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                                <h3 style={{ fontSize: '1rem', margin: 0 }}>Datos de {selectedTable}</h3>
                                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                                    <select
                                        value={rowLimit}
                                        onChange={e => {
                                            const newLimit = parseInt(e.target.value);
                                            setRowLimit(newLimit);
                                            fetchTableData(selectedTable, newLimit);
                                        }}
                                        style={{ width: 'auto', marginBottom: 0, padding: '0.3rem 0.5rem', fontSize: '0.8rem' }}
                                    >
                                        <option value={50}>50 filas</option>
                                        <option value={100}>100 filas</option>
                                        <option value={500}>500 filas</option>
                                        <option value={5000}>Todo (max 5000)</option>
                                    </select>
                                    <button onClick={() => fetchTableData()} className="btn" style={{ padding: '0.4rem' }}>
                                        <RefreshCw size={14} className={loading ? 'spin' : ''} />
                                    </button>
                                </div>
                            </div>
                            <div className="table-responsive" style={{ maxHeight: '600px', overflow: 'auto', border: '1px solid var(--border-color)', borderRadius: '8px' }}>
                                <table className="admin-table" style={{ fontSize: '0.7rem', width: 'max-content', minWidth: '100%' }}>
                                    <thead style={{ position: 'sticky', top: 0, background: 'var(--bg-surface)', zIndex: 10 }}>
                                        <tr>
                                            <th style={{ sticky: 'left', background: 'var(--bg-surface)', zIndex: 11 }}>Acciones</th>
                                            {tableData.length > 0 && Object.keys(tableData[0]).map(k => (
                                                <th key={k} style={{ whiteSpace: 'nowrap', borderBottom: '2px solid var(--primary-color)' }}>{k}</th>
                                            ))}
                                        </tr>
                                    </thead>
                                    <tbody>
                                        {tableData.map((row, idx) => (
                                            <tr key={idx}>
                                                <td style={{ display: 'flex', gap: '0.5rem', sticky: 'left', background: 'var(--bg-app)', borderRight: '1px solid var(--border-color)' }}>
                                                    <button onClick={() => setEditingRow({ ...row })} className="action-btn edit" title="Editar"><Edit size={12} /></button>
                                                    <button onClick={() => deleteRow(row)} className="action-btn delete" title="Borrar"><Trash2 size={12} /></button>
                                                </td>
                                                {Object.values(row).map((v, i) => (
                                                    <td key={i} style={{ whiteSpace: 'nowrap', maxWidth: '300px', overflow: 'hidden', textOverflow: 'ellipsis' }}>
                                                        {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                                                    </td>
                                                ))}
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                            </div>
                        </>
                    ) : (
                        <div style={{ textAlign: 'center', padding: '5rem', opacity: 0.5 }}>
                            <Database size={48} style={{ marginBottom: '1rem' }} />
                            <h4 style={{ color: 'var(--primary-color)', marginBottom: '0.5rem' }}>Visor de Base de Datos</h4>
                            <p>Selecciona una tabla de la lista lateral para inspeccionar sus registros.</p>
                            <p style={{ fontSize: '0.8rem', marginTop: '1rem' }}>Usa el buscador para filtrar tablas específicas.</p>
                        </div>
                    )}
                </section>
            </div>

            <section className="glass-card" style={{ padding: '1.5rem' }}>
                <h3 style={{ fontSize: '1rem', marginBottom: '1rem' }}>Terminal SQL Directo (Solo Super Admin)</h3>
                <textarea
                    value={sqlQuery}
                    onChange={e => setSqlQuery(e.target.value)}
                    placeholder="SELECT * FROM devices WHERE is_active = false;"
                    rows={4}
                    style={{ width: '100%', background: '#000', color: '#0f0', fontFamily: 'monospace', padding: '1rem', borderRadius: '8px', border: '1px solid var(--primary-color)' }}
                />
                <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: '1rem' }}>
                    <button onClick={executeSql} className="btn btn-primary" disabled={loading}>Ejecutar SQL</button>
                </div>
                {sqlResult && (
                    <div style={{ marginTop: '1rem', padding: '1rem', background: 'rgba(0,0,0,0.5)', borderRadius: '8px', overflowX: 'auto' }}>
                        <pre style={{ fontSize: '0.75rem' }}>{JSON.stringify(sqlResult, null, 2)}</pre>
                    </div>
                )}
            </section>

            {editingRow && (
                <div className="modal-overlay">
                    <div className="modal-content" style={{ maxWidth: '800px' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
                            <h3 style={{ margin: 0 }}>Editar Fila en {selectedTable}</h3>
                            <button onClick={() => setEditingRow(null)} className="btn"><X size={18} /></button>
                        </div>

                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem', maxHeight: '60vh', overflowY: 'auto', padding: '0.5rem' }}>
                            {Object.keys(editingRow).map(key => (
                                <div key={key} className="field-group">
                                    <label style={{ fontSize: '0.8rem', opacity: 0.7 }}>{key}</label>
                                    {key === 'id' ? (
                                        <div style={{ padding: '0.6rem 1rem', background: 'rgba(255,255,255,0.05)', borderRadius: '8px', fontSize: '0.9rem', color: 'var(--primary-color)', fontWeight: 'bold' }}>
                                            {editingRow[key]}
                                        </div>
                                    ) : typeof editingRow[key] === 'boolean' ? (
                                        <div
                                            onClick={() => setEditingRow({ ...editingRow, [key]: !editingRow[key] })}
                                            className="toggle-container"
                                            style={{ marginTop: '0.5rem' }}
                                        >
                                            <div className={`toggle-switch ${editingRow[key] ? 'on' : ''}`} />
                                            <span style={{ fontSize: '0.85rem' }}>{editingRow[key] ? 'Activado' : 'Desactivado'}</span>
                                        </div>
                                    ) : (
                                        <textarea
                                            value={editingRow[key] === null ? '' : typeof editingRow[key] === 'object' ? JSON.stringify(editingRow[key], null, 2) : editingRow[key]}
                                            onChange={e => {
                                                let val = e.target.value;
                                                // Intentar parsear JSON si parece objeto
                                                if (typeof editingRow[key] === 'object' && editingRow[key] !== null) {
                                                    try { val = JSON.parse(e.target.value); } catch (err) { }
                                                }
                                                setEditingRow({ ...editingRow, [key]: val });
                                            }}
                                            rows={String(editingRow[key]).length > 50 ? 3 : 1}
                                            style={{ marginBottom: 0 }}
                                        />
                                    )}
                                </div>
                            ))}
                        </div>
                        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '1rem', marginTop: '2rem' }}>
                            <button onClick={() => setEditingRow(null)} className="btn">Cancelar</button>
                            <button onClick={saveRow} className="btn btn-primary" disabled={loading}>
                                {loading ? 'Guardando...' : 'Guardar Cambios'}
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

const CrmPanel = ({ token }) => {
    const [templates, setTemplates] = useState([]);
    const [activities, setActivities] = useState([]);
    const [promos, setPromos] = useState([]);
    const [variables, setVariables] = useState([]);
    const [currentMonth, setCurrentMonth] = useState(new Date());
    const [showActivityModal, setShowActivityModal] = useState(false);
    const [showTemplateModal, setShowTemplateModal] = useState(false);
    const [showNewTemplateModal, setShowNewTemplateModal] = useState(false);
    const [showPreviewModal, setShowPreviewModal] = useState(false);
    const [previewTemplate, setPreviewTemplate] = useState(null);
    const [showMassEmailModal, setShowMassEmailModal] = useState(false);
    const [selectedDate, setSelectedDate] = useState(null);
    const [selectedTemplate, setSelectedTemplate] = useState(null);
    const [editingCopy, setEditingCopy] = useState(null);
    const [newActivity, setNewActivity] = useState({ title: '', description: '', is_holiday: false, send_auto_greeting: false, type: 'evento' });
    const [newTemplate, setNewTemplate] = useState({ name: '', subject: '', body: '', category: 'general', is_active: true });
    const [massEmail, setMassEmail] = useState({ template_id: null, target: 'companies', promo_name: '', promo_code: '', promo_discount: '' });
    const [sending, setSending] = useState(false);
    const [seedStatus, setSeedStatus] = useState('');
    const fetchData = () => {
        fetch(`${API_BASE}/admin/crm/templates`, { headers: { 'Authorization': `Bearer ${token}` } }).then(r => r.json()).then(d => setTemplates(Array.isArray(d) ? d : [])).catch(() => setTemplates([]));
        fetch(`${API_BASE}/admin/crm/calendar`, { headers: { 'Authorization': `Bearer ${token}` } }).then(r => r.json()).then(d => setActivities(Array.isArray(d) ? d : [])).catch(() => setActivities([]));
        fetch(`${API_BASE}/admin/crm/promotions`, { headers: { 'Authorization': `Bearer ${token}` } }).then(r => r.json()).then(d => setPromos(Array.isArray(d) ? d : [])).catch(() => setPromos([]));
        fetch(`${API_BASE}/admin/crm/templates/variables`, { headers: { 'Authorization': `Bearer ${token}` } }).then(r => r.json()).then(d => setVariables(Array.isArray(d) ? d : [])).catch(() => { });
    };
    useEffect(() => { fetchData(); }, [token]);
    useEffect(() => { if (templates.length === 0 && !seedStatus) { setSeedStatus('seeding'); Promise.all([fetch(`${API_BASE}/admin/crm/templates/seed`, { method: 'POST', headers: { 'Authorization': `Bearer ${token}` } }), fetch(`${API_BASE}/admin/crm/calendar/holidays`, { method: 'POST', headers: { 'Authorization': `Bearer ${token}` } })]).then(() => { setSeedStatus('done'); fetchData(); }).catch(() => setSeedStatus('error')); } }, [templates.length]);
    const handleSaveActivity = async () => { if (!newActivity.title || !selectedDate) return; const r = await fetch(`${API_BASE}/admin/crm/calendar`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` }, body: JSON.stringify({ ...newActivity, activity_date: selectedDate.toISOString() }) }); if (r.ok) { setShowActivityModal(false); setNewActivity({ title: '', description: '', is_holiday: false, send_auto_greeting: false, type: 'evento' }); fetchData(); } };
    const handleDeleteActivity = async (id) => { if (!confirm('¿Eliminar esta actividad?')) return; await fetch(`${API_BASE}/admin/crm/calendar/${id}`, { method: 'DELETE', headers: { 'Authorization': `Bearer ${token}` } }); fetchData(); };
    const handleSaveEditingCopy = async () => {
        if (!editingCopy) return;
        const r = await fetch(`${API_BASE}/admin/crm/templates`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` }, body: JSON.stringify(editingCopy) });
        if (r.ok) { setShowTemplateModal(false); setEditingCopy(null); fetchData(); }
    };
    const handleCreateTemplate = async () => { if (!newTemplate.name || !newTemplate.subject) return; const r = await fetch(`${API_BASE}/admin/crm/templates`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` }, body: JSON.stringify(newTemplate) }); if (r.ok) { setShowNewTemplateModal(false); setNewTemplate({ name: '', subject: '', body: '', category: 'general', is_active: true }); fetchData(); } };
    const handleDeleteTemplate = async (id) => { if (!confirm('¿Eliminar esta plantilla personalizada?')) return; const r = await fetch(`${API_BASE}/admin/crm/templates/${id}`, { method: 'DELETE', headers: { 'Authorization': `Bearer ${token}` } }); if (r.ok) fetchData(); else { const d = await r.json(); alert(d.detail || 'Error'); } };
    const handleRevertTemplate = async (id) => { if (!confirm('¿Restaurar esta plantilla a su versión original?')) return; const r = await fetch(`${API_BASE}/admin/crm/templates/${id}/revert`, { method: 'POST', headers: { 'Authorization': `Bearer ${token}` } }); if (r.ok) { fetchData(); setShowTemplateModal(false); } };
    const toggleTemplate = async (t) => { await fetch(`${API_BASE}/admin/crm/templates`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` }, body: JSON.stringify({ ...t, is_active: !t.is_active }) }); fetchData(); };
    const handleSendMassEmail = async () => { setSending(true); try { const r = await fetch(`${API_BASE}/admin/crm/mass-email`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` }, body: JSON.stringify(massEmail) }); const d = await r.json(); alert(`✅ Enviados: ${d.sent} | Errores: ${d.errors} | Total: ${d.total}`); setShowMassEmailModal(false); } catch (e) { alert('Error al enviar'); } setSending(false); };
    const openDuplicateEditor = (tmpl) => {
        const copy = { ...tmpl, id: undefined, name: tmpl.name + '_copia', is_system: false };
        setSelectedTemplate(tmpl);
        setEditingCopy(copy);
        setShowTemplateModal(true);
    };
    const openCustomEditor = (tmpl) => {
        setSelectedTemplate(null);
        setEditingCopy({ ...tmpl });
        setShowTemplateModal(true);
    };
    const insertVariable = (v) => { if (editingCopy) setEditingCopy({ ...editingCopy, body: (editingCopy.body || '') + v }); };
    const insertVariableNew = (v) => { setNewTemplate({ ...newTemplate, body: (newTemplate.body || '') + v }); };
    const getDaysInMonth = (date) => { const y = date.getFullYear(), m = date.getMonth(); let fd = new Date(y, m, 1).getDay(); fd = (fd === 0 ? 6 : fd - 1); const dim = new Date(y, m + 1, 0).getDate(), days = [], pld = new Date(y, m, 0).getDate(); for (let i = fd - 1; i >= 0; i--) days.push({ date: new Date(y, m - 1, pld - i), otherMonth: true }); for (let i = 1; i <= dim; i++) days.push({ date: new Date(y, m, i), currentMonth: true }); const rem = 42 - days.length; for (let i = 1; i <= rem; i++) days.push({ date: new Date(y, m + 1, i), otherMonth: true }); return days; };
    const monthName = currentMonth.toLocaleString('es-ES', { month: 'long', year: 'numeric' });
    const calendarDays = getDaysInMonth(currentMonth);
    const catLabels = { bienvenida: '👋 Bienvenida', cobranza: '💰 Cobranza', marketing: '📣 Marketing', soporte: '🛠️ Soporte', general: '📋 General' };
    const catColors = { bienvenida: '#10b981', cobranza: '#fbbf24', marketing: '#a855f7', soporte: '#00e5ff', general: '#6b7280' };
    const templateNames = {
        welcome_verification: 'Bienvenida (Verificación)',
        welcome_crm: 'Bienvenida (CRM)',
        sales_proposal: 'Propuesta Comercial',
        follow_up: 'Seguimiento',
        recovery: 'Recuperación de Cliente',
        apk_download: 'Descarga de App TV',
        payment_confirmation: 'Confirmación de Pago',
        payment_instructions: 'Instrucciones de Pago',
        expiry_reminder: 'Recordatorio de Vencimiento',
        birthday_greeting: 'Felicitación de Cumpleaños',
        holiday_greeting: 'Saludo de Festividades',
        expiry_7: 'Aviso de Vencimiento (7 días)',
        expiry_1: 'Aviso de Vencimiento (1 día)',
        welcome: 'Bienvenida (General)',
        payment_received: 'Pago Recibido',
        account_suspended: 'Cuenta Suspendida',
        promo_announcement: 'Anuncio Promocional',
        birthday: 'Aniversario de Empresa'
    };
    const grouped = {};
    templates.forEach(t => { const c = t.category || 'general'; if (!grouped[c]) grouped[c] = []; grouped[c].push(t); });
    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>
            <section>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                    <h3 style={{ fontSize: '1.1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Mail size={18} /> Plantillas de Email ({templates.length})</h3>
                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                        <button className="btn" onClick={() => setShowMassEmailModal(true)} style={{ fontSize: '0.75rem', padding: '6px 14px', background: 'rgba(168,85,247,0.2)', borderColor: '#a855f7' }}>📨 Email Masivo</button>
                        <button className="btn btn-primary" onClick={() => setShowNewTemplateModal(true)} style={{ fontSize: '0.75rem', padding: '6px 14px' }}>+ Nueva Plantilla</button>
                    </div>
                </div>
                {templates.length === 0 && seedStatus === 'seeding' && <div className="glass-card" style={{ padding: '2rem', textAlign: 'center', opacity: 0.7 }}>⏳ Inicializando plantillas...</div>}
                {Object.entries(grouped).map(([cat, tmpls]) => (
                    <div key={cat} style={{ marginBottom: '1.5rem' }}>
                        <div style={{ fontSize: '0.85rem', fontWeight: 'bold', marginBottom: '0.5rem', color: catColors[cat] || '#888' }}>{catLabels[cat] || cat}</div>
                        <div className="grid-2">
                            {tmpls.map(tmpl => (
                                <div key={tmpl.id || tmpl.name} className="glass-card" style={{ padding: '1rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderLeft: `3px solid ${catColors[tmpl.category] || '#666'}` }}>
                                    <div style={{ flex: 1, minWidth: 0 }}>
                                        <div style={{ fontWeight: 'bold', fontSize: '0.85rem' }}>{tmpl.is_system && <span title="Sistema" style={{ fontSize: '0.7rem', opacity: 0.5 }}>🔒 </span>}{templateNames[tmpl.name] || tmpl.name.replace(/_/g, ' ')}</div>
                                        <div style={{ fontSize: '0.7rem', opacity: 0.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{tmpl.subject}</div>
                                    </div>
                                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', flexShrink: 0 }}>
                                        <button onClick={() => { setPreviewTemplate(tmpl); setShowPreviewModal(true); }} className="btn" style={{ fontSize: '0.65rem', padding: '3px 10px' }} title="Ver vista previa">👁️</button>
                                        {tmpl.is_system ? (
                                            <button onClick={() => openDuplicateEditor(tmpl)} className="btn" style={{ fontSize: '0.65rem', padding: '3px 10px' }} title="Crear copia editable">📋 Duplicar</button>
                                        ) : (
                                            <button onClick={() => openCustomEditor(tmpl)} className="btn" style={{ fontSize: '0.65rem', padding: '3px 10px' }}>✏️ Editar</button>
                                        )}
                                        {!tmpl.is_system && <button onClick={() => handleDeleteTemplate(tmpl.id)} className="btn" style={{ fontSize: '0.65rem', padding: '3px 10px', color: '#ef4444', borderColor: '#ef4444' }}>✕</button>}
                                        <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }} title={tmpl.is_active ? 'Activo' : 'Inactivo'}>
                                            <input type="checkbox" checked={tmpl.is_active} onChange={() => toggleTemplate(tmpl)} style={{ cursor: 'pointer', width: '16px', height: '16px', accentColor: '#c8ff00' }} />
                                        </div>
                                    </div>
                                </div>
                            ))}
                        </div>
                    </div>
                ))}
            </section>
            <section>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
                    <h3 style={{ fontSize: '1.1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}><Calendar size={18} /> Calendario de Marketing</h3>
                    <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center' }}>
                        <button className="btn" onClick={() => setCurrentMonth(new Date(new Date(currentMonth).setMonth(currentMonth.getMonth() - 1)))} style={{ padding: '4px 8px' }}>◀</button>
                        <span style={{ textTransform: 'capitalize', fontWeight: 'bold', minWidth: '170px', textAlign: 'center' }}>{monthName}</span>
                        <button className="btn" onClick={() => setCurrentMonth(new Date(new Date(currentMonth).setMonth(currentMonth.getMonth() + 1)))} style={{ padding: '4px 8px' }}>▶</button>
                    </div>
                </div>
                <div className="calendar-container">
                    <div className="calendar-grid">
                        {['Lun', 'Mar', 'Mié', 'Jue', 'Vie', 'Sáb', 'Dom'].map(d => <div key={d} className="calendar-day-header">{d}</div>)}
                        {calendarDays.map((day, i) => {
                            const ds = day.date.toISOString().split('T')[0];
                            const evts = activities.filter(a => a.activity_date && a.activity_date.split('T')[0] === ds);
                            const dps = promos.filter(p => p.valid_from && p.valid_from.split('T')[0] <= ds && p.valid_to && p.valid_to.split('T')[0] >= ds);
                            const isToday = new Date().toDateString() === day.date.toDateString();
                            const holidays = evts.filter(e => e.is_holiday);
                            const hasH = holidays.length > 0;
                            return (
                                <div key={i} className={`calendar-day ${day.otherMonth ? 'other-month' : ''} ${isToday ? 'today' : ''}`}
                                    style={hasH ? { background: 'rgba(239,68,68,0.18)', borderColor: 'rgba(239,68,68,0.5)', boxShadow: 'inset 0 0 12px rgba(239,68,68,0.15)' } : {}}
                                    onClick={() => { setSelectedDate(day.date); setNewActivity({ title: '', description: '', is_holiday: false, send_auto_greeting: false, type: 'evento' }); setShowActivityModal(true); }}>
                                    <div className="calendar-date-number" style={hasH ? { color: '#ef4444', fontWeight: 'bold', fontSize: '1rem' } : {}}>{day.date.getDate()}</div>
                                    {holidays.map((h, idx) => (
                                        <div key={`h-${idx}`} style={{ background: 'rgba(239,68,68,0.35)', color: '#fecaca', padding: '2px 4px', borderRadius: '4px', fontSize: '0.65rem', fontWeight: 'bold', lineHeight: '1.2', marginBottom: '2px', borderLeft: '3px solid #ef4444' }} onClick={ev => ev.stopPropagation()}>
                                            🔴 {h.title}
                                            <span onClick={ev => { ev.stopPropagation(); handleDeleteActivity(h.id); }} style={{ marginLeft: '3px', cursor: 'pointer', opacity: 0.5 }}>✕</span>
                                        </div>
                                    ))}
                                    {evts.filter(e => !e.is_holiday).map((e, idx) => (
                                        <div key={`e-${idx}`} className="calendar-event event-activity" onClick={ev => ev.stopPropagation()}>
                                            📅 {e.title}
                                            <span onClick={ev => { ev.stopPropagation(); handleDeleteActivity(e.id); }} style={{ marginLeft: '4px', cursor: 'pointer', opacity: 0.5, fontSize: '0.6rem' }}>✕</span>
                                        </div>
                                    ))}
                                    {dps.map((p, idx) => <div key={`p-${idx}`} className="calendar-event event-promo">🏷️ {p.code}</div>)}
                                </div>
                            );
                        })}
                    </div>
                </div>
            </section>
            <Modal isOpen={showActivityModal} onClose={() => setShowActivityModal(false)} title={`Agregar a: ${selectedDate?.toLocaleDateString('es-VE')}`}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <div>
                        <label className="label">Tipo</label>
                        <div style={{ display: 'flex', gap: '0.5rem' }}>
                            {[{ id: 'evento', label: '📅 Evento' }, { id: 'feriado', label: '🔴 Feriado' }, { id: 'promocion', label: '🏷️ Promoción' }].map(t => (
                                <button key={t.id} onClick={() => setNewActivity({ ...newActivity, type: t.id, is_holiday: t.id === 'feriado' })} className="btn" style={{ flex: 1, fontSize: '0.8rem', padding: '8px', background: newActivity.type === t.id ? 'rgba(200,255,0,0.2)' : '', borderColor: newActivity.type === t.id ? '#c8ff00' : '' }}>{t.label}</button>
                            ))}
                        </div>
                    </div>
                    <div><label className="label">Título</label><input value={newActivity.title} onChange={e => setNewActivity({ ...newActivity, title: e.target.value })} placeholder="Ej: Black Friday, Día del Trabajador..." /></div>
                    <div><label className="label">Descripción</label><textarea value={newActivity.description || ''} onChange={e => setNewActivity({ ...newActivity, description: e.target.value })} rows={3} placeholder="Detalles..." style={{ width: '100%', background: 'rgba(0,0,0,0.2)', color: 'white', border: '1px solid rgba(255,255,255,0.1)', padding: '0.5rem', borderRadius: '8px' }} /></div>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', fontSize: '0.85rem' }}><input type="checkbox" checked={newActivity.send_auto_greeting} onChange={e => setNewActivity({ ...newActivity, send_auto_greeting: e.target.checked })} /> Saludo automático a empresas</label>
                    {newActivity.type === 'promocion' && <div style={{ background: 'rgba(200,255,0,0.05)', padding: '1rem', borderRadius: '8px', border: '1px solid rgba(200,255,0,0.2)', fontSize: '0.8rem' }}>📨 Al guardar, podrás enviar un email masivo con la plantilla "promo_announcement".</div>}
                    <button className="btn btn-primary" onClick={handleSaveActivity} style={{ width: '100%' }}>Guardar en Calendario</button>
                </div>
            </Modal>
            <Modal isOpen={showTemplateModal} onClose={() => { setShowTemplateModal(false); setEditingCopy(null); setSelectedTemplate(null); }} title={selectedTemplate ? `Duplicar: ${selectedTemplate.name.replace(/_/g, ' ')}` : `Editar: ${editingCopy?.name?.replace(/_/g, ' ') || ''}`}>
                {editingCopy && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                        {selectedTemplate && <div style={{ background: 'rgba(200,255,0,0.08)', padding: '0.75rem', borderRadius: '8px', border: '1px solid rgba(200,255,0,0.2)', fontSize: '0.8rem' }}>📋 Estás creando una <strong>copia editable</strong> de la plantilla original. La plantilla original no será modificada.</div>}
                        <div><label className="label">Nombre de la copia</label><input value={editingCopy.name} onChange={e => setEditingCopy({ ...editingCopy, name: e.target.value.toLowerCase().replace(/\s+/g, '_') })} /></div>
                        <div><label className="label">Asunto</label><input value={editingCopy.subject} onChange={e => setEditingCopy({ ...editingCopy, subject: e.target.value })} /></div>
                        <div><label className="label">Categoría</label><select value={editingCopy.category || 'general'} onChange={e => setEditingCopy({ ...editingCopy, category: e.target.value })} style={{ width: '100%', background: 'rgba(0,0,0,0.3)', color: 'white', border: '1px solid rgba(255,255,255,0.1)', padding: '0.5rem', borderRadius: '8px' }}><option value="bienvenida">👋 Bienvenida</option><option value="cobranza">💰 Cobranza</option><option value="marketing">📣 Marketing</option><option value="soporte">🛠️ Soporte</option><option value="general">📋 General</option></select></div>
                        <div><label className="label">Cuerpo (HTML)</label><textarea id="tmpl-body-ed" value={editingCopy.body} onChange={e => setEditingCopy({ ...editingCopy, body: e.target.value })} rows={12} style={{ width: '100%', background: 'rgba(0,0,0,0.3)', color: '#e0e0e0', border: '1px solid rgba(255,255,255,0.1)', padding: '0.75rem', borderRadius: '8px', fontFamily: 'monospace', fontSize: '0.8rem' }} /></div>
                        <div style={{ background: 'rgba(0,0,0,0.2)', padding: '0.75rem', borderRadius: '8px', border: '1px solid rgba(200,255,0,0.15)' }}>
                            <div style={{ fontSize: '0.8rem', fontWeight: 'bold', color: '#c8ff00', marginBottom: '0.5rem' }}>📋 Variables <span style={{ fontWeight: 'normal', opacity: 0.6 }}>(clic para insertar)</span></div>
                            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem' }}>{variables.map((v, i) => <button key={i} onClick={() => insertVariable(v.var)} title={`${v.desc} — Ej: ${v.example}`} style={{ background: 'rgba(200,255,0,0.1)', border: '1px solid rgba(200,255,0,0.3)', color: '#c8ff00', padding: '2px 8px', borderRadius: '12px', fontSize: '0.7rem', cursor: 'pointer' }}>{v.var}</button>)}</div>
                        </div>
                        <button className="btn btn-primary" onClick={handleSaveEditingCopy} style={{ width: '100%' }}>{selectedTemplate ? '📋 Crear Copia' : '💾 Guardar Cambios'}</button>
                    </div>
                )}
            </Modal>
            <Modal isOpen={showNewTemplateModal} onClose={() => setShowNewTemplateModal(false)} title="Nueva Plantilla de Email">
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <div><label className="label">Nombre (sin espacios)</label><input value={newTemplate.name} onChange={e => setNewTemplate({ ...newTemplate, name: e.target.value.toLowerCase().replace(/\s+/g, '_') })} placeholder="ej: aviso_mantenimiento" /></div>
                    <div><label className="label">Categoría</label><select value={newTemplate.category} onChange={e => setNewTemplate({ ...newTemplate, category: e.target.value })} style={{ width: '100%', background: 'rgba(0,0,0,0.3)', color: 'white', border: '1px solid rgba(255,255,255,0.1)', padding: '0.5rem', borderRadius: '8px' }}><option value="bienvenida">👋 Bienvenida</option><option value="cobranza">💰 Cobranza</option><option value="marketing">📣 Marketing</option><option value="soporte">🛠️ Soporte</option><option value="general">📋 General</option></select></div>
                    <div><label className="label">Asunto</label><input value={newTemplate.subject} onChange={e => setNewTemplate({ ...newTemplate, subject: e.target.value })} placeholder="Asunto del correo..." /></div>
                    <div><label className="label">Cuerpo (HTML)</label><textarea value={newTemplate.body} onChange={e => setNewTemplate({ ...newTemplate, body: e.target.value })} rows={8} style={{ width: '100%', background: 'rgba(0,0,0,0.3)', color: '#e0e0e0', border: '1px solid rgba(255,255,255,0.1)', padding: '0.75rem', borderRadius: '8px', fontFamily: 'monospace', fontSize: '0.8rem' }} /></div>
                    <div style={{ background: 'rgba(0,0,0,0.2)', padding: '0.75rem', borderRadius: '8px', border: '1px solid rgba(200,255,0,0.15)' }}>
                        <div style={{ fontSize: '0.75rem', fontWeight: 'bold', color: '#c8ff00', marginBottom: '0.4rem' }}>📋 Variables (clic para insertar)</div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.3rem' }}>{variables.map((v, i) => <button key={i} onClick={() => insertVariableNew(v.var)} title={`${v.desc} — Ej: ${v.example}`} style={{ background: 'rgba(200,255,0,0.1)', border: '1px solid rgba(200,255,0,0.3)', color: '#c8ff00', padding: '2px 8px', borderRadius: '12px', fontSize: '0.65rem', cursor: 'pointer' }}>{v.var}</button>)}</div>
                    </div>
                    <button className="btn btn-primary" onClick={handleCreateTemplate} style={{ width: '100%' }}>Crear Plantilla</button>
                </div>
            </Modal>
            <Modal isOpen={showMassEmailModal} onClose={() => setShowMassEmailModal(false)} title="📨 Envío Masivo de Emails">
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    <div>
                        <label className="label">Destinatarios</label>
                        <div style={{ display: 'flex', gap: '0.5rem' }}>
                            {[{ id: 'companies', label: '🏢 Empresas' }, { id: 'leads', label: '🧲 Leads/Contactos' }, { id: 'all', label: '📨 Todos' }].map(t => (
                                <button key={t.id} onClick={() => setMassEmail({ ...massEmail, target: t.id })} className="btn" style={{ flex: 1, fontSize: '0.75rem', padding: '8px', background: massEmail.target === t.id ? 'rgba(168,85,247,0.25)' : '', borderColor: massEmail.target === t.id ? '#a855f7' : '' }}>{t.label}</button>
                            ))}
                        </div>
                        <div style={{ fontSize: '0.7rem', opacity: 0.5, marginTop: '0.3rem' }}>
                            {massEmail.target === 'companies' && 'Envía a todas las empresas activas registradas.'}
                            {massEmail.target === 'leads' && 'Envía a contactos del formulario y leads capturados por Benry.'}
                            {massEmail.target === 'all' && 'Envía a empresas activas + leads/contactos (sin duplicados).'}
                        </div>
                    </div>
                    <div><label className="label">Plantilla</label><select value={massEmail.template_id || ''} onChange={e => setMassEmail({ ...massEmail, template_id: e.target.value ? parseInt(e.target.value) : null })} style={{ width: '100%', background: 'rgba(0,0,0,0.3)', color: 'white', border: '1px solid rgba(255,255,255,0.1)', padding: '0.5rem', borderRadius: '8px' }}><option value="">-- Seleccionar --</option>{templates.filter(t => t.is_active).map(t => <option key={t.id} value={t.id}>{t.name.replace(/_/g, ' ')} ({t.category})</option>)}</select></div>
                    <div style={{ borderTop: '1px solid rgba(255,255,255,0.08)', paddingTop: '0.75rem' }}>
                        <div style={{ fontSize: '0.8rem', fontWeight: 'bold', marginBottom: '0.5rem', color: '#c8ff00' }}>Variables de Promoción (opcional)</div>
                        <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                            <input value={massEmail.promo_name} onChange={e => setMassEmail({ ...massEmail, promo_name: e.target.value })} placeholder="Nombre promo" style={{ flex: 1, minWidth: '120px' }} />
                            <input value={massEmail.promo_code} onChange={e => setMassEmail({ ...massEmail, promo_code: e.target.value })} placeholder="Código" style={{ flex: 1, minWidth: '80px' }} />
                            <input value={massEmail.promo_discount} onChange={e => setMassEmail({ ...massEmail, promo_discount: e.target.value })} placeholder="Descuento %" style={{ flex: 1, minWidth: '80px' }} />
                        </div>
                    </div>
                    <button className="btn btn-primary" onClick={handleSendMassEmail} disabled={!massEmail.template_id || sending} style={{ width: '100%', opacity: (!massEmail.template_id || sending) ? 0.5 : 1 }}>{sending ? '⏳ Enviando...' : '📨 Enviar'}</button>
                </div>
            </Modal>
            <Modal isOpen={showPreviewModal} onClose={() => setShowPreviewModal(false)} title={previewTemplate ? `Vista Previa: ${previewTemplate.name}` : 'Vista Previa'}>
                <div style={{ background: '#fff', color: '#000', padding: '1.5rem', borderRadius: '8px', maxHeight: '70vh', overflowY: 'auto', border: '1px solid #ddd' }}>
                    {previewTemplate && <div dangerouslySetInnerHTML={{ __html: previewTemplate.body }} />}
                </div>
                <div style={{ marginTop: '1rem', textAlign: 'right' }}>
                    <button className="btn" onClick={() => setShowPreviewModal(false)}>Cerrar</button>
                </div>
            </Modal>
        </div>
    );
};

const SalesPanel = ({ token }) => {
    const [promos, setPromos] = useState([]);
    const [affiliates, setAffiliates] = useState([]);
    const [showPromoModal, setShowPromoModal] = useState(false);
    const [showAffiliateModal, setShowAffiliateModal] = useState(false);
    const [newPromo, setNewPromo] = useState({ name: '', code: '', discount_pct: 10, valid_from: new Date().toISOString().split('T')[0], valid_to: '', is_active: true });
    const [newAffiliate, setNewAffiliate] = useState({ name: '', email: '', code: '', commission_pct: 10 });

    const fetchData = () => {
        fetch(`${API_BASE}/admin/crm/promotions`, { headers: { 'Authorization': `Bearer ${token}` } }).then(res => res.json()).then(setPromos);
        fetch(`${API_BASE}/admin/crm/affiliates`, { headers: { 'Authorization': `Bearer ${token}` } }).then(res => res.json()).then(setAffiliates);
    };

    useEffect(() => { fetchData(); }, [token]);

    const savePromo = async () => {
        const res = await fetch(`${API_BASE}/admin/crm/promotions`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
            body: JSON.stringify(newPromo)
        });
        if (res.ok) { setShowPromoModal(false); fetchData(); }
    };

    const saveAffiliate = async () => {
        const res = await fetch(`${API_BASE}/admin/crm/affiliates`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
            body: JSON.stringify(newAffiliate)
        });
        if (res.ok) { setShowAffiliateModal(false); fetchData(); }
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>
            <div className="grid-2">
                <div className="glass-card">
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '1rem' }}>
                        <h3 style={{ fontSize: '1rem' }}><Gift size={18} /> Promociones Activas</h3>
                        <button className="btn btn-primary" onClick={() => setShowPromoModal(true)} style={{ padding: '2px 8px', fontSize: '0.7rem' }}>+ Nueva</button>
                    </div>
                    {promos.map((p, i) => (
                        <div key={i} style={{ padding: '0.5rem', background: 'rgba(255,255,255,0.03)', borderRadius: '8px', marginBottom: '0.5rem', fontSize: '0.8rem', display: 'flex', justifyContent: 'space-between' }}>
                            <div>
                                <div style={{ fontWeight: 'bold' }}>{p.code} ({p.discount_pct}%)</div>
                                <div style={{ opacity: 0.6 }}>{p.name}</div>
                            </div>
                            <div className={`badge-status ${p.is_active ? 'active' : ''}`}>{p.is_active ? 'Activa' : 'Pausada'}</div>
                        </div>
                    ))}
                </div>
                <div className="glass-card">
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '1rem' }}>
                        <h3 style={{ fontSize: '1rem' }}><Target size={18} /> Marketing de Afiliados</h3>
                        <button className="btn btn-primary" onClick={() => setShowAffiliateModal(true)} style={{ padding: '2px 8px', fontSize: '0.7rem' }}>+ Reclutar</button>
                    </div>
                    {affiliates.map((af, i) => (
                        <div key={i} style={{ padding: '0.5rem', display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', borderBottom: '1px solid rgba(255,255,255,0.05)' }}>
                            <span>{af.name} ({af.code})</span>
                            <span style={{ fontWeight: 'bold', color: '#10b981' }}>{af.total_referred} Refs</span>
                        </div>
                    ))}
                </div>
            </div>

            <Modal isOpen={showPromoModal} onClose={() => setShowPromoModal(false)} title="Nueva Promoción">
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
                    <input placeholder="Nombre" value={newPromo.name} onChange={e => setNewPromo({ ...newPromo, name: e.target.value })} />
                    <input placeholder="Código (CUPON)" value={newPromo.code} onChange={e => setNewPromo({ ...newPromo, code: e.target.value.toUpperCase() })} />
                    <input type="number" placeholder="Descuento %" value={newPromo.discount_pct} onChange={e => setNewPromo({ ...newPromo, discount_pct: e.target.value })} />
                    <div className="grid-2">
                        <div><label className="label">Desde</label><input type="date" value={newPromo.valid_from} onChange={e => setNewPromo({ ...newPromo, valid_from: e.target.value })} /></div>
                        <div><label className="label">Hasta</label><input type="date" value={newPromo.valid_to} onChange={e => setNewPromo({ ...newPromo, valid_to: e.target.value })} /></div>
                    </div>
                    <button className="btn btn-primary" onClick={savePromo} style={{ width: '100%', marginTop: '1rem' }}>Crear Promoción</button>
                </div>
            </Modal>

            <Modal isOpen={showAffiliateModal} onClose={() => setShowAffiliateModal(false)} title="Nuevo Afiliado">
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
                    <input placeholder="Nombre Completo" value={newAffiliate.name} onChange={e => setNewAffiliate({ ...newAffiliate, name: e.target.value })} />
                    <input placeholder="Email" value={newAffiliate.email} onChange={e => setNewAffiliate({ ...newAffiliate, email: e.target.value })} />
                    <input placeholder="Código de Afiliado" value={newAffiliate.code} onChange={e => setNewAffiliate({ ...newAffiliate, code: e.target.value.toLowerCase() })} />
                    <input type="number" placeholder="Comisión %" value={newAffiliate.commission_pct} onChange={e => setNewAffiliate({ ...newAffiliate, commission_pct: e.target.value })} />
                    <button className="btn btn-primary" onClick={saveAffiliate} style={{ width: '100%', marginTop: '1rem' }}>Registrar Afiliado</button>
                </div>
            </Modal>

            <div className="glass-card">
                <h3 style={{ fontSize: '1.1rem', marginBottom: '1rem' }}>Marketing Social Status</h3>
                <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap' }}>
                    {['Instagram', 'Facebook', 'TikTok', 'WhatsApp'].map(plat => (
                        <div key={plat} style={{ flex: 1, minWidth: '150px', background: 'rgba(255,255,255,0.03)', padding: '1rem', borderRadius: '12px', textAlign: 'center' }}>
                            <div style={{ fontSize: '0.9rem', fontWeight: 'bold' }}>{plat}</div>
                            <div style={{ fontSize: '0.7rem', opacity: 0.6 }}>Tracking Links: OK</div>
                            <button className="btn" style={{ width: '100%', marginTop: '0.5rem', fontSize: '0.7rem' }}>Ver Dashboard</button>
                        </div>
                    ))}
                </div>
            </div>
        </div>
    );
};

// --- HELPER: extracción de ID de YouTube (misma lógica que client.tv y YouTubePlayer) ---
const extractYoutubeId = (url) => {
    if (!url) return null;
    const value = String(url).trim();
    if (/^[a-zA-Z0-9_-]{11}$/.test(value)) return value;
    const match = value.match(/(?:youtube\.com\/(?:[^\/]+\/.+\/|(?:v|e(?:mbed)?|shorts|live)\/|.*[?&]v=)|youtu\.be\/)([^"&?\/\s]{11})/);
    return match ? match[1] : null;
};

// --- COMPONENTE REUTILIZABLE: entrada de URL de YouTube con validación y preview ---
const YouTubeInput = ({ value, onChange, label, placeholder, disabled, style }) => {
    const [videoId, setVideoId] = useState(null);
    const [title, setTitle] = useState(null);
    const [valid, setValid] = useState(false);

    useEffect(() => {
        const id = extractYoutubeId(value);
        setVideoId(id);
        setValid(!!id);
    }, [value]);

    // Título opcional vía oEmbed de YouTube (se ignora silenciosamente si falla/CORS)
    useEffect(() => {
        if (!videoId) {
            setTitle(null);
            return;
        }
        fetch(`https://www.youtube.com/oembed?url=https://www.youtube.com/watch?v=${videoId}&format=json`, { mode: 'cors' })
            .then(res => (res.ok ? res.json() : null))
            .then(data => data && data.title ? setTitle(data.title) : null)
            .catch(() => { });
    }, [videoId]);

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', ...style }}>
            {label && (
                <label style={{ fontSize: '0.65rem', opacity: 0.65, marginBottom: 0, fontWeight: '600' }}>{label}</label>
            )}
            <div style={{ position: 'relative', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <input
                    value={value || ''}
                    onChange={e => onChange(e.target.value)}
                    disabled={disabled}
                    placeholder={placeholder || 'https://youtube.com/...'}
                    style={{
                        flex: 1,
                        minWidth: 0,
                        padding: '0.7rem 0.7rem 0.7rem 2.7rem',
                        border: `1px solid ${!disabled && value && !valid ? '#ef4444' : valid ? '#10b981' : 'var(--border-color)'}`,
                        borderRadius: '6px',
                        background: 'rgba(0,0,0,0.25)',
                        color: '#fff',
                        fontSize: '0.85rem',
                        outline: 'none',
                        transition: 'border-color 0.2s, box-shadow 0.2s',
                        boxShadow: !disabled && value && !valid ? '0 0 0 3px rgba(239,68,68,0.2)' : valid ? '0 0 0 3px rgba(16,185,129,0.2)' : 'none'
                    }}
                />
                {valid && videoId && (
                    <div style={{
                        position: 'absolute',
                        left: '0.55rem',
                        top: '50%',
                        transform: 'translateY(-50%)',
                        width: 22,
                        height: 22,
                        borderRadius: '4px',
                        overflow: 'hidden',
                        border: '1px solid rgba(255,255,255,0.25)',
                        background: '#000'
                    }}>
                        <img src={`https://img.youtube.com/vi/${videoId}/default.jpg`} alt="" style={{ width: '100%', height: '100%', objectFit: 'cover', display: 'block' }} />
                    </div>
                )}
            </div>
            {!disabled && value && !valid && (
                <p style={{ margin: 0, fontSize: '0.7rem', color: '#ef4444', display: 'flex', alignItems: 'center', gap: '0.4rem' }}>
                    <AlertCircle size={12} strokeWidth={2} /> URL de YouTube inválida
                </p>
            )}
            {valid && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.4rem', fontSize: '0.7rem', color: '#10b981' }}>
                    <CheckCircle size={12} strokeWidth={2} /> URL válida{title && ` · ${title}`}
                </div>
            )}
            {valid && videoId && (
                <div style={{ marginTop: '0.5rem', borderRadius: '6px', overflow: 'hidden', border: '1px solid rgba(255,255,255,0.1)', background: '#000' }}>
                    <img src={`https://img.youtube.com/vi/${videoId}/hqdefault.jpg`} alt="Vista previa del video" style={{ width: '100%', height: 'auto', display: 'block' }} />
                </div>
            )}
        </div>
    );
};

const MasterAdManager = ({ token }) => {
    const [ad, setAd] = useState({ video_playlist: ['', '', ''], ticker_messages: [], ad_scripts: [] });
    const [loading, setLoading] = useState(false);
    const [newTicker, setNewTicker] = useState('');
    const [newScript, setNewScript] = useState('');

    useEffect(() => {
        fetch(`${API_BASE}/admin/global-ad`, { headers: { 'Authorization': `Bearer ${token}` } })
            .then(res => res.json())
            .then(data => {
                setAd({
                    video_playlist: Array.isArray(data.video_playlist) ? data.video_playlist : [data.video_url || '', '', ''],
                    ticker_messages: Array.isArray(data.ticker_messages) ? data.ticker_messages : [],
                    ad_scripts: Array.isArray(data.ad_scripts) ? data.ad_scripts : []
                });
            })
            .catch(err => console.error("Error loading global ad:", err));
    }, []);

    const handleSave = async () => {
        setLoading(true);
        try {
            await fetch(`${API_BASE}/admin/global-ad`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify(ad)
            });
            alert("Publicidad Global Actualizada");
        } catch (err) { alert("Error al guardar"); }
        setLoading(false);
    };

    const addTicker = () => {
        if (!newTicker.trim()) return;
        setAd({ ...ad, ticker_messages: [...ad.ticker_messages, newTicker.trim()] });
        setNewTicker('');
    };

    const addScript = () => {
        if (!newScript.trim()) return;
        setAd({ ...ad, ad_scripts: [...ad.ad_scripts, newScript.trim()] });
        setNewScript('');
    };

    const updateVideo = (idx, val) => {
        const next = [...ad.video_playlist];
        while (next.length < 3) next.push('');
        next[idx] = val;
        setAd({ ...ad, video_playlist: next });
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2rem' }}>
            <div className="grid-2">
                <div className="glass-card" style={{ padding: '1.5rem' }}>
                    <h3 style={{ fontSize: '1rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <PlayCircle size={18} color="var(--primary-color)" /> Playlist Publicitaria (Max 3)
                    </h3>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.8rem' }}>
                        {[0, 1, 2].map(idx => (
                            <div key={idx}>
                                <YouTubeInput
                                    label={`URL Video ${idx + 1} (YouTube o Google Drive)`}
                                    value={ad.video_playlist[idx] || ''}
                                    onChange={v => updateVideo(idx, v)}
                                    placeholder="https://youtube.com/... o https://drive.google.com/file/d/.../view"
                                />
                            </div>
                        ))}
                    </div>
                </div>

                <div className="glass-card" style={{ padding: '1.5rem' }}>
                    <h3 style={{ fontSize: '1rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <Type size={18} color="var(--primary-color)" /> Cintillo Rotativo
                    </h3>
                    <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem' }}>
                        <input value={newTicker} onChange={e => setNewTicker(e.target.value)} placeholder="Nuevo mensaje..." style={{ marginBottom: 0 }} />
                        <button className="btn" onClick={addTicker}><Plus size={16} /></button>
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                        {ad.ticker_messages.map((m, i) => (
                            <div key={i} style={{ display: 'flex', justifyContent: 'space-between', background: 'rgba(255,255,255,0.05)', padding: '0.5rem', borderRadius: '6px', fontSize: '0.85rem' }}>
                                <span>{m}</span>
                                <button style={{ border: 'none', background: 'none', color: '#f43f5e', cursor: 'pointer' }} onClick={() => setAd({ ...ad, ticker_messages: ad.ticker_messages.filter((_, idx) => idx !== i) })}><Trash2 size={14} /></button>
                            </div>
                        ))}
                    </div>
                </div>
            </div>

            <div className="glass-card" style={{ padding: '1.5rem' }}>
                <h3 style={{ fontSize: '1rem', marginBottom: '1rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                    <ShieldCheck size={18} color="var(--primary-color)" /> Scripts Publicitarios (Scripts Google/Meta)
                </h3>
                <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem' }}>
                    <textarea value={newScript} onChange={e => setNewScript(e.target.value)} placeholder="Pega el código del script aquí..." rows={2} style={{ flex: 1, marginBottom: 0 }} />
                    <button className="btn" onClick={addScript} style={{ alignSelf: 'flex-end' }}><Plus size={16} /></button>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(200px, 1fr))', gap: '1rem' }}>
                    {ad.ad_scripts.map((s, i) => (
                        <div key={i} style={{ position: 'relative', background: '#000', padding: '0.5rem', borderRadius: '6px', fontSize: '0.7rem', maxHeight: '100px', overflow: 'hidden', border: '1px solid rgba(255,255,255,0.1)' }}>
                            <code style={{ opacity: 0.5 }}>{s.substring(0, 100)}...</code>
                            <button style={{ position: 'absolute', top: '5px', right: '5px', border: 'none', background: 'rgba(244, 63, 94, 0.8)', color: 'white', borderRadius: '4px', cursor: 'pointer', padding: '2px' }} onClick={() => setAd({ ...ad, ad_scripts: ad.ad_scripts.filter((_, idx) => idx !== i) })}><X size={12} /></button>
                        </div>
                    ))}
                </div>
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'center', color: '#fbbf24', fontSize: '0.8rem' }}>
                    <AlertCircle size={16} />
                    <span>Solo visible en planes <strong>FREE</strong>.</span>
                </div>
                <button className="btn btn-primary" onClick={handleSave} disabled={loading} style={{ padding: '0.8rem 2.5rem' }}>
                    {loading ? 'Guardando...' : 'Publicar Cambios Masivos'}
                </button>
            </div>
        </div>
    );
};

const PaymentForm = ({ companies, onSave, onCancel }) => {
    const [data, setData] = useState({ company_id: companies[0]?.id || '', amount: 0, payment_method: 'transfer', description: 'Mensualidad TV Screen', payment_date: new Date().toISOString() });
    return (
        <form onSubmit={e => { e.preventDefault(); onSave(data); }} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
            <div>
                <label>Empresa Destino</label>
                <select value={data.company_id} onChange={e => setData({ ...data, company_id: parseInt(e.target.value) })} required>
                    <option value="">Seleccione...</option>
                    {companies.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
                </select>
            </div>
            <div className="grid-2">
                <div><label>Monto (USD)</label><input type="number" step="0.01" value={data.amount} onChange={e => setData({ ...data, amount: parseFloat(e.target.value) })} required /></div>
                <div>
                    <label>Metodo</label>
                    <select value={data.payment_method} onChange={e => setData({ ...data, payment_method: e.target.value })}>
                        <option value="transfer">Transferencia</option>
                        <option value="cash">Efectivo</option>
                        <option value="zelle">Zelle / Otros</option>
                    </select>
                </div>
            </div>
            <div><label>Descripción / Nota</label><input value={data.description} onChange={e => setData({ ...data, description: e.target.value })} /></div>
            <button type="submit" className="btn btn-primary" style={{ marginTop: '0.5rem' }}>Registrar Pago</button>
        </form>
    );
};

const SidebarEditor = ({ company, onChange, disabled }) => {
    const ds = (typeof company?.design_settings === 'string' ? safeParse(company.design_settings) : company?.design_settings) || {};
    const content = (typeof company?.sidebar_content === 'string' ? safeParse(company.sidebar_content, []) : company?.sidebar_content) || [];
    const updateDesign = (f, v) => !disabled && onChange({ design_settings: { ...ds, [f]: v } });
    const updateContent = (val) => !disabled && onChange({ sidebar_content: val });

    const addGroup = () => {
        const newGroup = { items: [{ type: 'text', value: 'Promotion', font_size: '1.4rem', color: '#ffffff', weight: 'bold' }], duration: 10 };
        updateContent([...content, newGroup]);
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', opacity: disabled ? 0.6 : 1 }}>
            <SectionGuide
                title="Guía de Barra Lateral"
                text="Configura el ancho de la columna lateral, colores o imagen de textura de fondo, animación de los bloques promocionales y el listado de productos o promociones."
            />
            <div className="glass-card" style={{ borderLeft: '4px solid var(--primary-color)' }}>
                <div className="section-title"><Palette size={18} /> Diseño Lateral <FieldHelp text="Ajusta el ancho (%), efectos visuales, colores y textura de fondo de la barra lateral." /></div>
                <div className="grid-2">
                    <div><label>Ancho (%) <FieldHelp text="Porcentaje del ancho total de la pantalla ocupado por la barra lateral (recomendado 20% - 28%)." /></label><input type="range" min="15" max="45" value={ds.sidebar_width || 22} onChange={e => updateDesign('sidebar_width', parseInt(e.target.value))} /></div>
                    <div><label>Efecto <FieldHelp text="Estilo visual del panel lateral: Normal, Cristal 3D o Neón." /></label><select value={ds.sidebar_effect || 'none'} onChange={e => updateDesign('sidebar_effect', e.target.value)}><option value="none">Normal</option><option value="glass_3d">Cristal</option><option value="neon_glow">Neón</option></select></div>
                </div>
                <div className="grid-2" style={{ marginTop: '1rem' }}>
                    <div><label>Fondo</label><input type="color" value={ds.sidebar_bg || '#1e293b'} onChange={e => updateDesign('sidebar_bg', e.target.value)} /></div>
                    <div><label>Texto</label><input type="color" value={ds.sidebar_text || '#ffffff'} onChange={e => updateDesign('sidebar_text', e.target.value)} /></div>
                </div>
                <div style={{ marginTop: '0.8rem' }}>
                    <label>Imagen / Textura de Fondo (URL) <FieldHelp text="Pega una URL de imagen o enlace de Google Drive para usar una textura personalizada en la barra lateral." /></label>
                    <input value={ds.sidebar_bg_image || ''} onChange={e => updateDesign('sidebar_bg_image', e.target.value)} placeholder="https://... (opcional)" />
                </div>
                <div className="grid-2" style={{ marginTop: '1rem' }}>
                    <div>
                        <label>Animación de Bloques <FieldHelp text="Transición visual al cambiar entre bloques de promociones o productos." /></label>
                        <select value={ds.sidebar_animation || 'slide_up'} onChange={e => updateDesign('sidebar_animation', e.target.value)}>
                            <option value="slide_up">Deslizar Arriba</option>
                            <option value="fade">Desvanecer (Fade)</option>
                            <option value="slide_left">Deslizar Izquierda</option>
                            <option value="zoom">Zoom Suave</option>
                            <option value="none">Sin Animación</option>
                        </select>
                    </div>
                    <div>
                        <label>Escala de Fuente en Bloques</label>
                        <select value={ds.sidebar_font_scale || 'normal'} onChange={e => updateDesign('sidebar_font_scale', e.target.value)}>
                            <option value="compact">Compacta</option>
                            <option value="normal">Normal</option>
                            <option value="large">Grande</option>
                        </select>
                    </div>
                </div>
                <div style={{ marginTop: '1rem' }}>
                    <label>Subtítulo bajo Nombre (vacío para ocultar)</label>
                    <input
                        value={ds.side_subtitle !== undefined ? ds.side_subtitle : 'PANTALLAS PUBLI-INTELIGENTES'}
                        onChange={e => updateDesign('side_subtitle', e.target.value)}
                        placeholder="Ej: Café y Panadería Artesanal"
                    />
                </div>
                <div className="grid-2" style={{ marginTop: '0.9rem', gap: '0.5rem' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_card_frame !== false} onChange={e => updateDesign('show_card_frame', e.target.checked)} />
                        Mostrar Marco en Bloques
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_slide_counter === true} onChange={e => updateDesign('show_slide_counter', e.target.checked)} />
                        Mostrar Contador (01/03)
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_side_menu !== false} onChange={e => updateDesign('show_side_menu', e.target.checked)} />
                        Mostrar Menú / Precios
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_side_clock === true} onChange={e => updateDesign('show_side_clock', e.target.checked)} />
                        Reloj en Barra Lateral
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_side_footer !== false} onChange={e => updateDesign('show_side_footer', e.target.checked)} />
                        Mostrar Pie Lateral
                    </label>
                </div>
                {ds.show_side_menu !== false && (
                    <div style={{ marginTop: '0.7rem' }}>
                        <label>Presentación del Menú / Precios</label>
                        <select value={ds.side_menu_animation || 'rotate'} onChange={e => updateDesign('side_menu_animation', e.target.value)}>
                            <option value="rotate">Rotar con Animación</option>
                            <option value="marquee_vertical">Desplazamiento Vertical</option>
                            <option value="static">Lista Fija</option>
                        </select>
                    </div>
                )}
                {ds.show_side_footer !== false && (
                    <div className="grid-2" style={{ marginTop: '0.7rem', gap: '0.6rem' }}>
                        <div>
                            <label>Texto del Pie Lateral</label>
                            <input
                                value={ds.side_footer_text !== undefined ? ds.side_footer_text : 'VScreenS · Señalización inteligente'}
                                onChange={e => updateDesign('side_footer_text', e.target.value)}
                                placeholder="Texto debajo de los bloques..."
                            />
                        </div>
                        <div>
                            <label>Animación del Pie Lateral</label>
                            <select value={ds.side_footer_animation || 'marquee'} onChange={e => updateDesign('side_footer_animation', e.target.value)}>
                                <option value="marquee">Desplazamiento (Marquesina)</option>
                                <option value="pulse">Brillo Suave</option>
                                <option value="fade_slide">Entrada Suave</option>
                                <option value="none">Fijo</option>
                            </select>
                        </div>
                    </div>
                )}
            </div>
            <div className="glass-card">
                <div className="section-title"><Layout size={18} /> Logo y Encabezado <Tooltip text="Configure el logo y el texto fijo superior." /></div>
                <input value={company?.logo_url || ''} onChange={e => onChange({ logo_url: e.target.value })} placeholder="URL Logo..." />
                <div style={{ marginTop: '1rem' }}>
                    <label>Tipo Encabezado</label>
                    <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '1rem' }}>
                        {['text', 'banner'].map(t => <button key={t} className={`btn ${company?.sidebar_header_type === t ? 'btn-primary' : ''}`} onClick={() => onChange({ sidebar_header_type: t })} style={{ flex: 1 }}>{t.toUpperCase()}</button>)}
                    </div>
                    <input value={company?.sidebar_header_value || ''} onChange={e => onChange({ sidebar_header_value: e.target.value })} placeholder="Valor encabezado..." />
                </div>
            </div>
            <div className="glass-card">
                <div className="section-title"><Layout size={18} /> Publicidad en Barra Lateral <Tooltip text="Configure los bloques de contenido publicitario (Imágenes o Texto)." /></div>

                <div style={{ marginBottom: '1rem' }}>
                    <label>Distribución (Bloques)</label>
                    <div style={{ display: 'flex', gap: '0.5rem' }}>
                        {[1, 2, 3].map(n => (
                            <button
                                key={n}
                                className={`btn ${ds.sidebar_layout === n ? 'btn-primary' : ''}`}
                                onClick={() => updateDesign('sidebar_layout', n)}
                                style={{ flex: 1, fontWeight: 'bold' }}
                            >
                                {n} BLOQUE{n > 1 ? 'S' : ''}
                            </button>
                        ))}
                    </div>
                </div>

                <div className="ad-blocks-grid" style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                    {content.map((block, idx) => {
                        const updateBlock = (k, v) => {
                            const newContent = [...content];
                            newContent[idx] = { ...newContent[idx], [k]: v };
                            updateContent(newContent);
                        };
                        const removeBlock = () => {
                            const newContent = content.filter((_, i) => i !== idx);
                            updateContent(newContent);
                        };

                        return (
                            <div key={idx} className="glass-card" style={{ background: 'rgba(255,255,255,0.03)', padding: '0.8rem', position: 'relative' }}>
                                <button onClick={removeBlock} style={{ position: 'absolute', top: '5px', right: '5px', background: 'none', border: 'none', color: 'var(--error)', cursor: 'pointer' }}><X size={14} /></button>
                                <div style={{ marginBottom: '0.5rem', fontWeight: 'bold', fontSize: '0.8rem', color: 'var(--primary-color)' }}>BLOQUE #{idx + 1}</div>
                                <div className="grid-2">
                                    <div>
                                        <label>Tipo</label>
                                        <select value={block.type || 'image'} onChange={e => updateBlock('type', e.target.value)}>
                                            <option value="image">Imagen (Drive)</option>
                                            <option value="text">Texto</option>
                                        </select>
                                    </div>
                                    {block.type === 'text' && (
                                        <div><label>Fuente</label><input type="color" value={block.color || '#ffffff'} onChange={e => updateBlock('color', e.target.value)} /></div>
                                    )}
                                </div>

                                <div style={{ marginTop: '0.5rem' }}>
                                    <label>{block.type === 'image' ? 'URL Imagen (Drive)' : 'Contenido Texto'}</label>
                                    <input
                                        value={block.value || ''}
                                        onChange={e => updateBlock('value', e.target.value)}
                                        placeholder={block.type === 'image' ? 'https://drive.google.com...' : 'Ingrese texto promocional...'}
                                    />
                                </div>
                                {block.type === 'text' && (
                                    <>
                                        <div style={{ marginTop: '0.5rem' }}>
                                            <label>URL de Imagen acompañante (opcional)</label>
                                            <input
                                                value={block.image_url || ''}
                                                onChange={e => updateBlock('image_url', e.target.value)}
                                                placeholder="https://... o enlace de Google Drive"
                                            />
                                        </div>
                                        <div className="grid-2" style={{ marginTop: '0.5rem' }}>
                                            <div>
                                                <label>Tipografía</label>
                                                <select value={block.font_family || 'inherit'} onChange={e => updateBlock('font_family', e.target.value)}>
                                                    <option value="inherit">Defecto</option>
                                                    <option value="'Roboto', sans-serif">Roboto</option>
                                                    <option value="'Montserrat', sans-serif">Montserrat</option>
                                                    <option value="'Oswald', sans-serif">Oswald</option>
                                                    <option value="'Playfair Display', serif">Playfair</option>
                                                </select>
                                            </div>
                                            <div style={{ display: 'flex', gap: '0.5rem' }}>
                                                <div style={{ flex: 1 }}><label>Tamaño</label><input type="range" min="0.8" max="3" step="0.1" value={parseFloat(block.font_size) || 1.2} onChange={e => updateBlock('font_size', `${e.target.value}rem`)} /></div>
                                                <div style={{ flex: 1 }}><label>Peso</label><select value={block.weight || 'bold'} onChange={e => updateBlock('weight', e.target.value)}><option value="normal">Normal</option><option value="bold">Bold</option></select></div>
                                            </div>
                                        </div>
                                    </>
                                )}
                            </div>
                        );
                    })}
                </div>
                <button onClick={() => updateContent([...content, { type: 'image', value: '' }])} className="btn" style={{ marginTop: '1rem', width: '100%', fontSize: '0.75rem' }}>+ Añadir Nuevo Bloque (Rotación)</button>
            </div>

            <div className="glass-card">
                <div className="section-title"><Image size={18} /> Logo Inferior <Tooltip text="Logo secundario en la parte baja de la barra lateral." /></div>
                <input value={ds.sidebar_bottom_logo || ''} onChange={e => updateDesign('sidebar_bottom_logo', e.target.value)} placeholder="URL Logo (Drive)..." />
                <div className="grid-2" style={{ marginTop: '0.8rem' }}>
                    <div><label>Tamaño (%)</label><input type="range" min="10" max="100" value={ds.sidebar_bottom_logo_size || 50} onChange={e => updateDesign('sidebar_bottom_logo_size', parseInt(e.target.value))} /></div>
                    <div><label>Visibilidad</label><div className="toggle-container" onClick={() => updateDesign('show_bottom_logo', !ds.show_bottom_logo)}><div className={`toggle-switch ${ds.show_bottom_logo ? 'on' : 'off'}`}></div></div></div>
                </div>
            </div>

            {Array.isArray(company?.odoo_remote_products) && company.odoo_remote_products.length > 0 && (
                <div className="glass-card" style={{ borderLeft: '4px solid #f59e0b' }}>
                    <div className="section-title"><ShoppingCart size={18} /> Productos del Catálogo <FieldHelp text="Productos habilitados por el administrador desde tu catálogo. Puedes activar o desactivar su visualización en la barra lateral de tus pantallas." /></div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.8rem' }}>
                        <label style={{ fontSize: '0.8rem' }}>Mostrar Productos en Barra Lateral</label>
                        <div className="toggle-container" onClick={() => !disabled && onChange({ show_odoo_products_in_sidebar: !company?.show_odoo_products_in_sidebar })}>
                            <div className={`toggle-switch ${company?.show_odoo_products_in_sidebar !== false ? 'on' : 'off'}`}></div>
                        </div>
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.4rem' }}>
                        {company.odoo_remote_products.map(p => (
                            <div key={p.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: 'rgba(255,255,255,0.04)', padding: '0.45rem 0.65rem', borderRadius: '8px', fontSize: '0.8rem' }}>
                                <span>{p.name}</span>
                                <span style={{ color: '#fbbf24', fontWeight: 700 }}>${Number(p.list_price || 0).toFixed(2)}</span>
                            </div>
                        ))}
                    </div>
                </div>
            )}
        </div>
    );
};

const BottomBarEditor = ({ company, onChange, disabled }) => {
    const data = (typeof company?.bottom_bar_content === 'string' ? safeParse(company.bottom_bar_content) : company?.bottom_bar_content) || {};
    const ds = (typeof company?.design_settings === 'string' ? safeParse(company.design_settings) : company?.design_settings) || {};
    const [newMsgText, setNewMsgText] = useState('');

    const update = (k, v) => !disabled && onChange({ bottom_bar_content: { ...data, [k]: v } });
    const updateDesign = (k, v) => !disabled && onChange({ design_settings: { ...ds, [k]: v } });

    const messagesList = Array.isArray(data.messages) ? data.messages : [];
    const addTickerMsg = () => {
        if (disabled || !newMsgText.trim()) return;
        update('messages', [...messagesList, { text: newMsgText.trim(), is_active: true }]);
        setNewMsgText('');
    };
    const toggleTickerMsg = (idx) => {
        if (disabled) return;
        const next = messagesList.map((m, i) => i === idx ? { ...m, is_active: m.is_active === false } : m);
        update('messages', next);
    };
    const removeTickerMsg = (idx) => {
        if (disabled) return;
        update('messages', messagesList.filter((_, i) => i !== idx));
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem', opacity: disabled ? 0.6 : 1 }}>
            <SectionGuide
                title="Guía de Barra Inferior"
                text="Controla la altura, velocidad de desplazamiento del cintillo, redes sociales en marquesina, reloj inferior, tasa BCV y activa o desactiva mensajes individuales."
            />
            <div className="glass-card" style={{ borderLeft: '4px solid #10b981' }}>
                <div className="section-title"><Clock size={18} /> Ajustes Barra Inferior <FieldHelp text="Ajusta la velocidad de desplazamiento del texto, la altura de la franja y su textura de fondo." /></div>
                <div className="grid-2">
                    <div><label>Fondo Barra</label><input type="color" value={ds.bottom_bar_bg || '#8d6e63'} onChange={e => updateDesign('bottom_bar_bg', e.target.value)} /></div>
                    <div><label>Alto (%) <FieldHelp text="Porcentaje de altura de la pantalla que ocupa la barra inferior (recomendado 8% - 12%)." /></label><input type="range" min="5" max="25" value={ds.bottom_bar_height || 10} onChange={e => updateDesign('bottom_bar_height', parseInt(e.target.value))} /></div>
                </div>
                <div className="grid-2" style={{ marginTop: '0.8rem' }}>
                    <div><label>Velocidad (Seg) <FieldHelp text="Duración del ciclo de la marquesina en segundos. Menor número = más rápido." /></label><input type="range" min="5" max="120" value={ds.ticker_speed || 30} onChange={e => updateDesign('ticker_speed', parseInt(e.target.value))} /></div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginTop: '1.5rem' }}>
                        <label style={{ fontSize: '0.75rem' }}>Borde Sup.</label>
                        <div className="toggle-container" onClick={() => updateDesign('bottom_bar_border', !ds.bottom_bar_border)}><div className={`toggle-switch ${ds.bottom_bar_border ? 'on' : 'off'}`}></div></div>
                    </div>
                </div>
                <div style={{ marginTop: '0.8rem' }}>
                    <label>Imagen / Textura de Fondo Barra Inferior (URL) <FieldHelp text="URL de imagen o textura para el fondo del cintillo inferior." /></label>
                    <input value={ds.bottom_bar_bg_image || ''} onChange={e => updateDesign('bottom_bar_bg_image', e.target.value)} placeholder="https://... (opcional)" />
                </div>
                <div className="grid-2" style={{ marginTop: '0.8rem', gap: '0.5rem' }}>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.bottom_bar_auto_font !== false} onChange={e => updateDesign('bottom_bar_auto_font', e.target.checked)} />
                        Ajustar Fuente al Alto <FieldHelp text="Redimensiona automáticamente el tamaño de fuente y reloj al cambiar el alto de la barra inferior; desactiva para mantener tamaño fijo." />
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_social_in_ticker !== false} onChange={e => updateDesign('show_social_in_ticker', e.target.checked)} />
                        Redes en Marquesina <FieldHelp text="Incluye WhatsApp e Instagram dentro del texto en movimiento en lugar de fijarlos." />
                    </label>
                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', fontSize: '0.78rem', cursor: 'pointer' }}>
                        <input type="checkbox" checked={ds.show_bottom_clock !== false} onChange={e => updateDesign('show_bottom_clock', e.target.checked)} />
                        Reloj y Fecha Inferior <FieldHelp text="Muestra la hora y fecha en la esquina derecha de la barra inferior." />
                    </label>
                </div>
            </div>
            <div className="glass-card">
                <div className="section-title"><MessageSquare size={18} /> Contenido Cintillo <FieldHelp text="Agrega mensajes animados y enciende o apaga cada elemento individualmente con su switch." /></div>
                <label>Mensaje Principal del Cintillo (Animado)</label>
                <input value={data.static || ''} onChange={e => update('static', e.target.value)} placeholder="Ej: Bienvenidos a VScreenS" />

                <div style={{ marginTop: '0.9rem', paddingTop: '0.8rem', borderTop: '1px solid var(--border-color)' }}>
                    <label style={{ fontSize: '0.8rem', fontWeight: 700, display: 'block', marginBottom: '0.4rem' }}>
                        Mensajes Individuales (Switch Activo/Inactivo)
                    </label>
                    <div style={{ display: 'flex', gap: '0.5rem', marginBottom: '0.6rem' }}>
                        <input value={newMsgText} onChange={e => setNewMsgText(e.target.value)} placeholder="Nuevo aviso para la barra inferior..." style={{ marginBottom: 0 }} />
                        <button type="button" className="btn btn-primary" onClick={addTickerMsg}><Plus size={16} /></button>
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                        {messagesList.map((m, idx) => {
                            const text = typeof m === 'string' ? m : (m.text || '');
                            const active = typeof m === 'string' ? true : m.is_active !== false;
                            return (
                                <div key={idx} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.6rem', background: 'rgba(255,255,255,0.04)', padding: '0.45rem 0.65rem', borderRadius: '8px', opacity: active ? 1 : 0.55 }}>
                                    <span style={{ fontSize: '0.8rem', flex: 1 }}>{text}</span>
                                    <div className="toggle-container" onClick={() => toggleTickerMsg(idx)} title={active ? 'Visible en barra inferior' : 'Oculto en barra inferior'}>
                                        <div className={`toggle-switch ${active ? 'on' : 'off'}`}></div>
                                    </div>
                                    <button type="button" onClick={() => removeTickerMsg(idx)} style={{ border: 'none', background: 'none', color: '#f43f5e', cursor: 'pointer' }}><Trash2 size={14} /></button>
                                </div>
                            );
                        })}
                    </div>
                </div>

                <div style={{ marginTop: '1rem', paddingTop: '0.8rem', borderTop: '1px solid var(--border-color)' }}>
                    <label style={{ fontSize: '0.8rem', fontWeight: 700, display: 'block', marginBottom: '0.5rem' }}>
                        Redes y Contacto en Barra Inferior (Activar/Desactivar aquí)
                        <FieldHelp text="Controla directamente qué redes o teléfonos configurados en tu perfil aparecen en la barra inferior." />
                    </label>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
                        {[
                            { key: 'whatsapp', label: 'WhatsApp', val: data.whatsapp || company?.whatsapp },
                            { key: 'instagram', label: 'Instagram', val: data.instagram || company?.instagram },
                            { key: 'facebook', label: 'Facebook', val: data.facebook || company?.facebook },
                            { key: 'tiktok', label: 'TikTok', val: data.tiktok || company?.tiktok },
                            { key: 'phone', label: 'Teléfono', val: company?.phone }
                        ].filter(ch => ch.val).map(ch => {
                            const active = data[`${ch.key}_active`] !== false;
                            return (
                                <div key={ch.key} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '0.6rem', background: 'rgba(255,255,255,0.04)', padding: '0.45rem 0.65rem', borderRadius: '8px', opacity: active ? 1 : 0.55 }}>
                                    <span style={{ fontSize: '0.8rem' }}><strong>{ch.label}:</strong> {ch.val}</span>
                                    <div className="toggle-container" onClick={() => update(`${ch.key}_active`, !active)}>
                                        <div className={`toggle-switch ${active ? 'on' : 'off'}`}></div>
                                    </div>
                                </div>
                            );
                        })}
                    </div>
                </div>

                <div className="grid-2" style={{ marginTop: '1rem' }}>
                    <div><label>WhatsApp</label><input value={data.whatsapp || ''} onChange={e => update('whatsapp', e.target.value)} /></div>
                    <div><label>Instagram</label><input value={data.instagram || ''} onChange={e => update('instagram', e.target.value)} /></div>
                </div>

                <div style={{ marginTop: '1rem', paddingTop: '1rem', borderTop: '1px solid var(--border-color)' }}>
                    <label style={{ fontSize: '0.8rem', opacity: 0.8 }}>Tipografía (Ticker y Redes)</label>
                    <div className="grid-2">
                        <div><label>Color Texto</label><input type="color" value={ds.ticker_color || '#ffffff'} onChange={e => updateDesign('ticker_color', e.target.value)} /></div>
                        <div>
                            <label>Fuente</label>
                            <select value={ds.ticker_font || 'inherit'} onChange={e => updateDesign('ticker_font', e.target.value)}>
                                <option value="inherit">Defecto</option>
                                <option value="'Roboto', sans-serif">Roboto</option>
                                <option value="'Montserrat', sans-serif">Montserrat</option>
                                <option value="'Oswald', sans-serif">Oswald</option>
                                <option value="'Playfair Display', serif">Playfair</option>
                            </select>
                        </div>
                    </div>
                </div>
            </div>

            <div className="glass-card">
                <div className="section-title"><DollarSign size={18} /> Tasa BCV <Tooltip text="Muestre automáticamente la tasa del dólar oficial del BCV en el cintillo." /></div>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                    <label>Mostrar en TV</label>
                    <div className="toggle-container" onClick={() => updateDesign('show_bcv', !ds.show_bcv)}><div className={`toggle-switch ${ds.show_bcv ? 'on' : 'off'}`}></div></div>
                </div>
                {ds.show_bcv && (
                    <div className="grid-2">
                        <div><label>Color BCV</label><input type="color" value={ds.bcv_color || '#10b981'} onChange={e => updateDesign('bcv_color', e.target.value)} /></div>
                        <div>
                            <label>Fuente BCV</label>
                            <select value={ds.bcv_font || 'inherit'} onChange={e => updateDesign('bcv_font', e.target.value)}>
                                <option value="inherit">Defecto</option>
                                <option value="'Roboto Mono', monospace">Mono</option>
                                <option value="'Oswald', sans-serif">Oswald</option>
                            </select>
                        </div>
                    </div>
                )}
            </div>
        </div>
    );
};

const VideoEditor = ({ company, onChange }) => {
    const ds = (typeof company?.design_settings === 'string' ? safeParse(company.design_settings) : company?.design_settings) || {};
    const updateDesign = (k, v) => onChange({ design_settings: { ...ds, [k]: v } });
    const rawPlaylist = Array.isArray(company?.video_playlist) ? company.video_playlist : ['', '', ''];
    const normPlaylist = [0, 1, 2].map(i => {
        const entry = rawPlaylist[i];
        if (!entry) return { url: '', is_active: true };
        if (typeof entry === 'string') return { url: entry, is_active: true };
        return { url: entry.url || '', is_active: entry.is_active !== false };
    });
    const updatePlaylist = (i, patch) => {
        const next = normPlaylist.map((item, idx) => idx === i ? { ...item, ...patch } : item);
        onChange({ video_playlist: next });
    };

    const scheduled = Array.isArray(company?.scheduled_videos) ? company.scheduled_videos : [];
    const addScheduled = () => {
        onChange({
            scheduled_videos: [
                ...scheduled,
                { title: 'Video Programado', url: '', duration: 60, interval_minutes: 0, block_group: 'individual', display_mode: 'replace', overlay_fullscreen: true, is_active: true }
            ]
        });
    };
    const updateScheduled = (idx, patch) => {
        onChange({
            scheduled_videos: scheduled.map((s, i) => i === idx ? { ...s, ...patch } : s)
        });
    };
    const removeScheduled = (idx) => {
        onChange({ scheduled_videos: scheduled.filter((_, i) => i !== idx) });
    };

    return (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
            <SectionGuide
                title="Guía de Contenido TV, Playlist y Programados"
                text="Activa o desactiva cada video de tu playlist con su switch, configura tu enlace de Google Drive o programa videos con intervalo de repetición y orden secuencial o aleatorio."
            />
            <div className="glass-card" style={{ borderLeft: '4px solid #10b981' }}>
                <div className="section-title" style={{ justifyContent: 'space-between', width: '100%' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                        <Volume2 size={18} /> Ecualizador Visual Común (Playlist y Programados)
                        <FieldHelp text="Controla de forma unificada los niveles de audio, graves, medios y agudos tanto para la Playlist como para los Videos Programados." />
                    </span>
                    <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                        {[
                            { label: 'Plano', low: 0, mid: 0, high: 0 },
                            { label: 'Voz Clara', low: -2, mid: 4, high: 2 },
                            { label: 'Equilibrado', low: 0, mid: 2, high: 1 },
                            { label: 'Potente', low: 4, mid: 2, high: 3 }
                        ].map(preset => (
                            <button
                                key={preset.label}
                                type="button"
                                className="btn-secondary"
                                style={{ padding: '0.2rem 0.55rem', fontSize: '0.72rem' }}
                                onClick={() => onChange({
                                    design_settings: {
                                        ...ds,
                                        audio_eq_low: preset.low,
                                        audio_eq_mid: preset.mid,
                                        audio_eq_high: preset.high
                                    }
                                })}
                            >
                                {preset.label}
                            </button>
                        ))}
                    </div>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '1rem', marginTop: '0.75rem' }}>
                    {[
                        { key: 'audio_eq_low', label: 'Graves (100 Hz)', def: 0, color: '#38bdf8' },
                        { key: 'audio_eq_mid', label: 'Medios / Voz (2.4 kHz)', def: 2, color: '#10b981' },
                        { key: 'audio_eq_high', label: 'Agudos (8 kHz)', def: 1, color: '#a78bfa' }
                    ].map(band => {
                        const val = Number(ds[band.key] ?? band.def);
                        const pct = Math.max(4, Math.min(100, ((val + 12) / 24) * 100));
                        return (
                            <div key={band.key} style={{ padding: '0.7rem', borderRadius: '10px', background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.07)' }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.78rem', marginBottom: '0.45rem' }}>
                                    <span>{band.label}</span>
                                    <strong style={{ color: band.color }}>{val > 0 ? `+${val}` : val} dB</strong>
                                </div>
                                <div style={{ height: '42px', display: 'flex', alignItems: 'flex-end', gap: '4px', padding: '4px', background: 'rgba(0,0,0,0.28)', borderRadius: '6px', marginBottom: '0.45rem' }}>
                                    {[0.55, 0.85, 1, 0.85, 0.55].map((w, idx) => (
                                        <div key={idx} style={{ flex: 1, height: `${Math.max(10, pct * w)}%`, background: band.color, borderRadius: '3px', opacity: 0.85, transition: 'height 0.15s ease' }} />
                                    ))}
                                </div>
                                <input
                                    type="range"
                                    min={-12}
                                    max={12}
                                    step={1}
                                    value={val}
                                    onChange={e => updateDesign(band.key, Number(e.target.value))}
                                    style={{ width: '100%' }}
                                />
                            </div>
                        );
                    })}
                    <div style={{ padding: '0.7rem', borderRadius: '10px', background: 'rgba(255,255,255,0.03)', border: '1px solid rgba(255,255,255,0.07)', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                        <div>
                            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.78rem', marginBottom: '0.45rem' }}>
                                <span>Preamplificador</span>
                                <strong style={{ color: '#f59e0b' }}>{ds.audio_preamp ?? 100}%</strong>
                            </div>
                            <input
                                type="range"
                                min={0}
                                max={200}
                                step={5}
                                value={ds.audio_preamp ?? 100}
                                onChange={e => updateDesign('audio_preamp', Number(e.target.value))}
                                style={{ width: '100%' }}
                            />
                        </div>
                        <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', cursor: 'pointer', marginTop: '0.5rem', fontSize: '0.78rem' }}>
                            <input
                                type="checkbox"
                                checked={ds.audio_auto_equalizer !== false}
                                onChange={e => updateDesign('audio_auto_equalizer', e.target.checked)}
                            />
                            <span>Nivelador Automático (AGC)</span>
                        </label>
                    </div>
                </div>
            </div>
            <div className="glass-card" style={{ borderLeft: '4px solid #ef4444' }}>
                <div className="section-title"><PlaySquare size={18} /> Fuente y Playlist (Switch Activo/Inactivo) <FieldHelp text="Selecciona si el TV reproducirá tu playlist de YouTube o tu video promocional en Google Drive. Cada video tiene su propio switch." /></div>
                <div className="grid-2" style={{ marginBottom: '1rem' }}>
                    <div>
                        <label>Fuente Principal</label>
                        <select value={company?.video_source || 'youtube'} onChange={e => onChange({ video_source: e.target.value })}>
                            <option value="youtube">Playlist YouTube</option>
                            <option value="drive">Google Drive (Video Promocional)</option>
                        </select>
                    </div>
                    <div>
                        <label>Transición entre Videos <FieldHelp text="Efecto visual al cambiar entre videos de la playlist (incluye modo aleatorio)." /></label>
                        <select value={ds.playlist_transition || 'fade'} onChange={e => updateDesign('playlist_transition', e.target.value)}>
                            <option value="fade">Desvanecer Suave (Fade)</option>
                            <option value="zoom">Zoom Cinematográfico</option>
                            <option value="slide_left">Deslizar Lateral</option>
                            <option value="blur">Desenfoque Elegante (Blur)</option>
                            <option value="random">🎲 Aleatorio</option>
                            <option value="none">Sin Transición</option>
                        </select>
                    </div>
                </div>
                {normPlaylist.map((item, i) => (
                    <div key={i} style={{ marginBottom: '0.8rem', padding: '0.6rem', borderRadius: '8px', background: 'rgba(255,255,255,0.03)', opacity: item.is_active ? 1 : 0.55 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.35rem' }}>
                            <span style={{ fontSize: '0.75rem', fontWeight: 700 }}>VIDEO {i + 1}</span>
                            <div className="toggle-container" onClick={() => updatePlaylist(i, { is_active: !item.is_active })} title={item.is_active ? 'Activo en TV' : 'Pausado en TV'}>
                                <div className={`toggle-switch ${item.is_active ? 'on' : 'off'}`}></div>
                            </div>
                        </div>
                        <YouTubeInput
                            label=""
                            value={item.url}
                            onChange={v => updatePlaylist(i, { url: v })}
                            placeholder="https://youtube.com/watch?v=... o Google Drive"
                        />
                    </div>
                ))}
                <div style={{ marginTop: '1rem' }}>
                    <label>Enlace de Google Drive <FieldHelp text="Pega el enlace compartido de Google Drive (ej. https://drive.google.com/file/d/.../view). Asegúrate de que esté compartido como 'Cualquier persona con el enlace'." /></label>
                    <input value={company?.google_drive_link || ''} onChange={e => onChange({ google_drive_link: e.target.value })} placeholder="https://drive.google.com/file/d/.../view" />
                </div>
            </div>

            <div className="glass-card" style={{ borderLeft: '4px solid #3b82f6' }}>
                <div className="section-title"><Calendar size={18} /> Videos Programados (YouTube o Drive) <FieldHelp text="Define el orden (secuencial o aleatorio), cada cuántos minutos se repite un video tras el anterior y activa/desactiva cada uno." /></div>
                <div className="grid-2" style={{ marginBottom: '1rem' }}>
                    <div>
                        <label>Orden de Reproducción <FieldHelp text="Secuencial reproduce en el orden de la lista; Aleatorio mezcla los videos programados." /></label>
                        <select value={company?.scheduled_play_mode || 'sequence'} onChange={e => onChange({ scheduled_play_mode: e.target.value })}>
                            <option value="sequence">En orden de lista</option>
                            <option value="random">Aleatorio</option>
                        </select>
                    </div>
                    <div>
                        <label>Transición en Promocionales <FieldHelp text="Efecto visual al entrar o salir de un promocional para evitar cortes secos." /></label>
                        <select value={ds.scheduled_transition || 'random'} onChange={e => updateDesign('scheduled_transition', e.target.value)}>
                            <option value="random">🎲 Aleatorio</option>
                            <option value="fade">Desvanecer Suave (Fade)</option>
                            <option value="zoom">Zoom Cinematográfico</option>
                            <option value="slide_left">Deslizar Lateral</option>
                            <option value="blur">Desenfoque Elegante (Blur)</option>
                            <option value="none">Sin Transición</option>
                        </select>
                    </div>
                </div>
                <div style={{ marginBottom: '1rem' }}>
                    <label>Transición de Capa Superpuesta <FieldHelp text="Efecto de entrada y salida para promocionales superpuestos sin audio (imágenes, GIF o videos cortos)." /></label>
                    <select value={ds.overlay_transition || 'zoom'} onChange={e => updateDesign('overlay_transition', e.target.value)}>
                        <option value="zoom">Zoom al Frente</option>
                        <option value="fade">Desvanecer Suave (Fade)</option>
                        <option value="slide_up">Subir desde Abajo</option>
                        <option value="slide_left">Deslizar Lateral</option>
                        <option value="blur">Desenfoque Elegante</option>
                        <option value="random">🎲 Aleatorio</option>
                    </select>
                </div>
                <div style={{ marginBottom: '1rem' }}>
                    <label>Frecuencia de Ads (Cada X videos) <FieldHelp text="Cantidad de videos antes de intercalar un anuncio." /></label>
                    <input type="number" min="1" max="10" value={company?.ad_frequency || 3} onChange={e => onChange({ ad_frequency: parseInt(e.target.value) || 3 })} />
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                    {scheduled.map((sv, idx) => {
                        const active = sv.is_active !== false;
                        return (
                            <div key={idx} style={{ padding: '0.75rem', borderRadius: '8px', background: 'rgba(255,255,255,0.04)', opacity: active ? 1 : 0.55 }}>
                                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.5rem' }}>
                                    <input value={sv.title || ''} onChange={e => updateScheduled(idx, { title: e.target.value })} placeholder="Título del video..." style={{ marginBottom: 0, flex: 1, marginRight: '0.5rem' }} />
                                    <div className="toggle-container" onClick={() => updateScheduled(idx, { is_active: !active })} title={active ? 'Activo' : 'Desactivado'}>
                                        <div className={`toggle-switch ${active ? 'on' : 'off'}`}></div>
                                    </div>
                                    <button type="button" onClick={() => removeScheduled(idx)} style={{ border: 'none', background: 'none', color: '#f43f5e', cursor: 'pointer', marginLeft: '0.4rem' }}><Trash2 size={15} /></button>
                                </div>
                                <input value={sv.url || ''} onChange={e => updateScheduled(idx, { url: e.target.value })} placeholder="URL de YouTube o Google Drive..." style={{ marginBottom: '0.5rem' }} />
                                <div className="grid-2">
                                    <div>
                                        <label style={{ fontSize: '0.72rem' }}>
                                            Duración: {sv.duration || 60} seg (= {((sv.duration || 60) / 60).toFixed(2)} min)
                                        </label>
                                        <div style={{ display: 'flex', gap: '0.4rem' }}>
                                            <input type="number" min="5" value={sv.duration || 60} onChange={e => updateScheduled(idx, { duration: parseInt(e.target.value) || 60 })} title="Segundos" />
                                            <input type="number" min="0.1" step="0.25" value={Number(((sv.duration || 60) / 60).toFixed(2))} onChange={e => updateScheduled(idx, { duration: Math.max(5, Math.round((parseFloat(e.target.value) || 1) * 60)) })} title="Minutos" />
                                        </div>
                                    </div>
                                    <div>
                                        <label style={{ fontSize: '0.72rem' }}>
                                            Repetir cada: {sv.interval_minutes || 0} min (= {(sv.interval_minutes || 0) * 60} seg)
                                        </label>
                                        <div style={{ display: 'flex', gap: '0.4rem' }}>
                                            <input type="number" min="0" value={sv.interval_minutes || 0} onChange={e => updateScheduled(idx, { interval_minutes: parseInt(e.target.value) || 0 })} title="Minutos" />
                                            <input type="number" min="0" step="30" value={(sv.interval_minutes || 0) * 60} onChange={e => updateScheduled(idx, { interval_minutes: Math.max(0, Math.round((parseInt(e.target.value) || 0) / 60)) })} title="Segundos" />
                                        </div>
                                    </div>
                                </div>
                                <div className="grid-2" style={{ marginTop: '0.5rem' }}>
                                    <div>
                                        <label style={{ fontSize: '0.72rem' }}>Agrupación (Separado o Continuo en Bloque)</label>
                                        <select value={sv.block_group || 'individual'} onChange={e => updateScheduled(idx, { block_group: e.target.value })}>
                                            <option value="individual">Individual (se reproduce solo)</option>
                                            <option value="bloque_1">Bloque 1 (juntos en secuencia)</option>
                                            <option value="bloque_2">Bloque 2 (juntos en secuencia)</option>
                                            <option value="bloque_3">Bloque 3 (juntos en secuencia)</option>
                                            <option value="bloque_4">Bloque 4 (juntos en secuencia)</option>
                                        </select>
                                    </div>
                                    <div>
                                        <label style={{ fontSize: '0.72rem' }}>Modo de Presentación</label>
                                        <select value={sv.display_mode || 'replace'} onChange={e => updateScheduled(idx, { display_mode: e.target.value })}>
                                            <option value="replace">Reemplazar Video (con su audio)</option>
                                            <option value="overlay">Superpuesto sin Audio (capa frontal)</option>
                                        </select>
                                    </div>
                                </div>
                                {(sv.display_mode === 'overlay') && (
                                    <label style={{ display: 'flex', alignItems: 'center', gap: '0.45rem', marginTop: '0.45rem', fontSize: '0.74rem', cursor: 'pointer' }}>
                                        <input
                                            type="checkbox"
                                            checked={sv.overlay_fullscreen !== false}
                                            onChange={e => updateScheduled(idx, { overlay_fullscreen: e.target.checked })}
                                        />
                                        <span>Mostrar superpuesto en pantalla completa (sin cortar el audio del video)</span>
                                    </label>
                                )}
                            </div>
                        );
                    })}
                </div>
                <button type="button" onClick={addScheduled} className="btn" style={{ marginTop: '0.8rem', width: '100%' }}>+ Agregar Video Programado</button>
            </div>
        </div>
    );
};

const MessagingSystem = ({ company, token }) => {
    const [msg, setMsg] = useState('');
    const [sending, setSending] = useState(false);

    const sendMessage = async () => {
        if (!msg) return;
        setSending(true);
        try {
            const res = await fetch(`${API_BASE}/companies/${company.id}/message`, {
                method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ text: msg, duration: 15, type: 'alert' })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.detail || "No se pudo enviar el aviso");
            setMsg('');
            alert("Mensaje enviado a las pantallas!");
        } catch (e) { alert(e.message || "Error al enviar el mensaje"); }
        setSending(false);
    };

    return (
        <div className="glass-card" style={{ borderTop: '4px solid #7c3aed' }}>
            <div className="section-title"><MessageSquare size={18} /> Mensajería Instantánea (Live)</div>
            <p style={{ fontSize: '0.7rem', opacity: 0.6, marginBottom: '1.5rem' }}>Envíe avisos urgentes o saludos que aparecerán inmediatamente en todas las TVs.</p>
            <textarea value={msg} onChange={e => setMsg(e.target.value)} placeholder="Escriba su mensaje aquí..." rows={3} style={{ background: 'rgba(0,0,0,0.3)' }}></textarea>
            <button onClick={sendMessage} className="btn btn-primary" style={{ width: '100%', padding: '1rem' }} disabled={sending || !msg}>
                <Power size={18} /> ENVIAR MENSAJE AHORA
            </button>
        </div>
    );
};

const MenuEditor = ({ companyId, token }) => {
    const [items, setItems] = useState([]);
    const [newItem, setNewItem] = useState({ name: '', price: 0, category: 'General', is_available: true });

    useEffect(() => {
        if (companyId) {
            fetch(`${API_BASE}/admin/companies/${companyId}/menus`, { headers: { 'Authorization': `Bearer ${token}` } })
                .then(res => res.json()).then(data => setItems(Array.isArray(data) ? data : [])).catch(e => { });
        }
    }, [companyId, token]);

    const addItem = async () => {
        if (!newItem.name) return;
        try {
            const res = await fetch(`${API_BASE}/admin/companies/${companyId}/menus/`, {
                method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify(newItem)
            });
            if (res.ok) {
                const added = await res.json();
                setItems([...items, added]);
                setNewItem({ name: '', price: 0, category: 'General', is_available: true });
            }
        } catch (e) { }
    };

    return (
        <div className="form-section">
            <div className="section-title"><HardDrive size={18} /> Menú Digital</div>
            <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr 1fr 50px', gap: '0.5rem', marginBottom: '1rem' }}>
                <input placeholder="Nombre" value={newItem.name} onChange={e => setNewItem({ ...newItem, name: e.target.value })} style={{ marginBottom: 0 }} />
                <input type="number" placeholder="Precio" value={newItem.price} onChange={e => setNewItem({ ...newItem, price: parseFloat(e.target.value) })} style={{ marginBottom: 0 }} />
                <input placeholder="Categoría" value={newItem.category} onChange={e => setNewItem({ ...newItem, category: e.target.value })} style={{ marginBottom: 0 }} />
                <button className="btn btn-primary" onClick={addItem}><Plus size={16} /></button>
            </div>
            <table className="admin-table">
                <tbody>
                    {items.map(i => (
                        <tr key={i.id}>
                            <td>{i.name}</td>
                            <td>{i.category}</td>
                            <td style={{ fontWeight: 'bold' }}>${i.price}</td>
                            <td><button onClick={async () => { await fetch(`${API_BASE}/admin/menus/${i.id}`, { method: 'DELETE', headers: { 'Authorization': `Bearer ${token}` } }); setItems(items.filter(x => x.id !== i.id)); }} className="action-btn suspend"><Trash2 size={12} /></button></td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
};

const UserForm = ({ companies, onSave, onCancel, initialData }) => {
    const [u, setU] = useState(initialData || { username: '', password: '', role: 'operador_empresa', company_id: '' });

    // Update form when initialData changes
    useEffect(() => {
        if (initialData) {
            setU({ ...initialData, password: '' }); // Don't pre-fill password for security
        }
    }, [initialData]);

    const isEditing = !!initialData;

    return (
        <div className="form-section">
            <label>Email / Usuario</label>
            <input
                value={u.username}
                onChange={e => setU({ ...u, username: e.target.value })}
                placeholder="email@ejemplo.com"
                disabled={isEditing} // Email shouldn't change when editing
            />
            <label>{isEditing ? 'Nueva Contraseña (dejar vacío para no cambiar)' : 'Contraseña'}</label>
            <input
                type="password"
                value={u.password}
                onChange={e => setU({ ...u, password: e.target.value })}
                placeholder={isEditing ? "Dejar vacío para mantener actual" : "********"}
            />
            <label>Rol</label>
            <select value={u.role} onChange={e => setU({ ...u, role: e.target.value })}>
                <option value="operador_empresa">Operador Empresa</option>
                <option value="admin_empresa">Admin Empresa</option>
                <option value="admin_master">Admin Master</option>
            </select>
            <label>Empresa (Opcional)</label>
            <select value={u.company_id || ''} onChange={e => setU({ ...u, company_id: e.target.value })}>
                <option value="">Ninguna / Master</option>
                {companies.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
            <div style={{ display: 'flex', gap: '1rem', marginTop: '1.5rem' }}>
                <button onClick={() => onSave(u)} className="btn btn-primary" style={{ flex: 1 }}>
                    Guardar
                </button>
                <button onClick={onCancel} className="btn" style={{ flex: 1 }}>Cancelar</button>
            </div>
        </div>
    );
};

const AdminProfileForm = ({ onSave, onCancel }) => {
    const [config, setConfig] = useState({ username: '', password: '' });
    return (
        <div>
            <label>Usuario / Email</label>
            <input value={config.username} onChange={e => setConfig({ ...config, username: e.target.value })} />
            <label>Nueva Contraseña</label>
            <input type="password" value={config.password} onChange={e => setConfig({ ...config, password: e.target.value })} />
            <div style={{ display: 'flex', gap: '1rem' }}><button onClick={() => onSave(config)} className="btn btn-primary" style={{ flex: 1 }}>Guardar</button>
                <button onClick={onCancel} className="btn" style={{ flex: 1 }}>Cerrar</button></div>
        </div>
    );
};

const YouTubePlayer = ({ keywords, isActive, ytReady }) => {
    const playerRef = React.useRef(null);
    const containerRef = React.useRef(null);
    const [isReady, setIsReady] = React.useState(false);
    const lastIdRef = React.useRef(null);

    const extractYoutubeId = (url) => {
        if (!url) return null;
        const regex = /(?:youtube\.com\/(?:[^\/]+\/.+\/|(?:v|e(?:mbed)?|shorts)\/|.*[?&]v=)|youtu\.be\/)([^"&?\/\s]{11})/;
        const match = url.match(regex);
        const result = (match && match[1]) ? match[1] : null;
        console.log("extractYoutubeId result for", url, "is", result);
        return result;
    };

    const getMappedId = (k) => {
        if (!k) return '5qap5aO4i9A';
        const trimmedK = k.toString().trim();
        const lowerK = trimmedK.toLowerCase();

        console.log("YouTubePlayer keywords:", trimmedK);

        if (lowerK.includes('youtube.com') || lowerK.includes('youtu.be')) {
            const extracted = extractYoutubeId(trimmedK);
            console.log("Extracted ID:", extracted);
            return extracted || '5qap5aO4i9A';
        }

        if (lowerK.includes('coffee') || lowerK.includes('jazz')) return 'CH50zuS8dd0';
        if (lowerK.includes('food') || lowerK.includes('restaurant')) return 'J1vL0yW9f70';
        if (lowerK.includes('city') || lowerK.includes('travel')) return 'JB0A8Me8EKk';
        if (lowerK.includes('beach') || lowerK.includes('ocean')) return 'n61ULEU7CO0';
        return '5qap5aO4i9A';
    };

    React.useEffect(() => {
        if (!isActive || !ytReady || !window.YT || !window.YT.Player) return;

        if (!playerRef.current && containerRef.current) {
            const initialId = getMappedId(keywords);
            lastIdRef.current = initialId;
            console.log("YouTubePlayer: Initializing with ID:", initialId);

            playerRef.current = new window.YT.Player(containerRef.current, {
                videoId: initialId,
                playerVars: {
                    autoplay: 1,
                    controls: 0,
                    mute: 1,
                    loop: 1,
                    playlist: initialId,
                    modestbranding: 1,
                    rel: 0
                },
                events: {
                    onReady: (e) => {
                        console.log("YouTubePlayer: Player Ready");
                        setIsReady(true);
                        e.target.playVideo();
                    },
                    onStateChange: (e) => {
                        if (e.data === window.YT.PlayerState.ENDED) {
                            e.target.playVideo(); // Force loop fallback
                        }
                    }
                }
            });
        }
    }, [isActive, ytReady]);

    React.useEffect(() => {
        if (isReady && playerRef.current && typeof playerRef.current.loadVideoById === 'function' && isActive) {
            const newId = getMappedId(keywords);
            if (newId === lastIdRef.current) return;

            console.log("YouTubePlayer updating to newId:", newId);
            lastIdRef.current = newId;

            playerRef.current.loadVideoById({
                videoId: newId
            });

            if (typeof playerRef.current.setPlaylist === 'function') {
                playerRef.current.setPlaylist([newId]);
                playerRef.current.setLoop(true);
            }
        }
    }, [keywords, isReady, isActive]);

    React.useEffect(() => {
        return () => {
            if (playerRef.current && typeof playerRef.current.destroy === 'function') {
                playerRef.current.destroy();
                playerRef.current = null;
            }
        };
    }, []);

    return <div style={{ width: '100%', height: '100%' }}><div ref={containerRef} style={{ width: '100%', height: '100%' }} /></div>;
};

const Helpdesk = ({ token, userRole }) => {
    const [tickets, setTickets] = useState([]);
    const [view, setView] = useState('list'); // list, detail, create
    const [selectedTicket, setSelectedTicket] = useState(null);
    const [newTicket, setNewTicket] = useState({ subject: '', category: 'technical', priority: 'normal', initial_message: '' });
    const [replyBody, setReplyBody] = useState('');
    const [loading, setLoading] = useState(false);

    useEffect(() => {
        if (view === 'list') fetchTickets();
    }, [view]);

    const fetchTickets = async () => {
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/admin/helpdesk/tickets`, { headers: { 'Authorization': `Bearer ${token}` } });
            const data = await res.json();
            setTickets(Array.isArray(data) ? data : []);
        } catch (e) { }
        setLoading(false);
    };

    const fetchTicketDetails = async (id) => {
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/admin/helpdesk/tickets/${id}`, { headers: { 'Authorization': `Bearer ${token}` } });
            const data = await res.json();
            setSelectedTicket(data);
            setView('detail');
        } catch (e) { alert("Error al cargar ticket"); }
        setLoading(false);
    };

    const createTicket = async () => {
        try {
            const res = await fetch(`${API_BASE}/admin/helpdesk/tickets`, {
                method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify(newTicket)
            });
            if (res.ok) {
                alert("Ticket Creado");
                setNewTicket({ subject: '', category: 'technical', priority: 'normal', initial_message: '' });
                setView('list');
            } else {
                const err = await res.json().catch(() => ({}));
                alert(err.detail || "Error al crear ticket");
            }
        } catch (e) { alert("Error"); }
    };

    const sendReply = async () => {
        if (!replyBody) return;
        try {
            await fetch(`${API_BASE}/admin/helpdesk/tickets/${selectedTicket.id}/reply`, {
                method: 'POST', headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ body: replyBody })
            });
            setReplyBody('');
            fetchTicketDetails(selectedTicket.id); // Refresh
        } catch (e) { alert("Error"); }
    };

    const updateStatus = async (status) => {
        try {
            await fetch(`${API_BASE}/admin/helpdesk/tickets/${selectedTicket.id}/status?status=${status}`, {
                method: 'PATCH', headers: { 'Authorization': `Bearer ${token}` }
            });
            fetchTicketDetails(selectedTicket.id);
        } catch (e) { }
    };

    return (
        <div className="glass-card">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
                <h2><LifeBuoy size={24} style={{ marginRight: '0.5rem' }} /> Centro de Ayuda</h2>
                {view === 'list' && (
                    <button className="btn btn-primary" onClick={() => setView('create')}>+ Nuevo Ticket</button>
                )}
                {view !== 'list' && (
                    <button className="btn" onClick={() => setView('list')}>← Volver</button>
                )}
            </div>

            {view === 'list' && (
                <div className="table-responsive">
                    <table className="admin-table">
                        <thead><tr><th>Asunto</th><th>Categoría</th><th>Estado</th><th>Prioridad</th><th>Actualizado</th><th>Acción</th></tr></thead>
                        <tbody>
                            {tickets.map(t => (
                                <tr key={t.id}>
                                    <td style={{ fontWeight: '600' }}>{t.subject}</td>
                                    <td>{t.category}</td>
                                    <td>
                                        <span className={`badge-status ${t.status === 'open' ? 'active' : t.status === 'closed' ? 'inactive' : 'pending'}`}>
                                            {t.status.toUpperCase()}
                                        </span>
                                    </td>
                                    <td>
                                        <span style={{ color: t.priority === 'urgent' ? '#ef4444' : t.priority === 'high' ? '#f59e0b' : '#10b981', fontWeight: 'bold' }}>
                                            {t.priority.toUpperCase()}
                                        </span>
                                    </td>
                                    <td style={{ fontSize: '0.8rem' }}>{new Date(t.updated_at).toLocaleString()}</td>
                                    <td><button className="action-btn view" onClick={() => fetchTicketDetails(t.id)}><Eye size={16} /></button></td>
                                </tr>
                            ))}
                            {tickets.length === 0 && <tr><td colSpan="6" style={{ textAlign: 'center', opacity: 0.5 }}>No hay tickets recientes</td></tr>}
                        </tbody>
                    </table>
                </div>
            )}

            {view === 'create' && (
                <div className="form-section">
                    <h3>Abriendo Nuevo Ticket</h3>
                    <input placeholder="Asunto" value={newTicket.subject} onChange={e => setNewTicket({ ...newTicket, subject: e.target.value })} />
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                        <select value={newTicket.category} onChange={e => setNewTicket({ ...newTicket, category: e.target.value })}>
                            <option value="technical">Soporte Técnico</option>
                            <option value="billing">Facturación</option>
                            <option value="general">General / Solicitud</option>
                        </select>
                        <select value={newTicket.priority} onChange={e => setNewTicket({ ...newTicket, priority: e.target.value })}>
                            <option value="low">Baja</option>
                            <option value="normal">Normal</option>
                            <option value="high">Alta</option>
                            <option value="urgent">Urgente</option>
                        </select>
                    </div>
                    <textarea placeholder="Describa su problema..." rows={5} value={newTicket.initial_message} onChange={e => setNewTicket({ ...newTicket, initial_message: e.target.value })} />
                    <button className="btn btn-primary" onClick={createTicket} disabled={!newTicket.subject || !newTicket.initial_message}>Enviar Ticket</button>
                </div>
            )}

            {view === 'detail' && selectedTicket && (
                <div className="ticket-detail">
                    <div style={{ padding: '1rem', background: 'rgba(255,255,255,0.05)', borderRadius: '8px', marginBottom: '1rem' }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                            <h3>#{selectedTicket.id} - {selectedTicket.subject}</h3>
                            {userRole === 'admin_master' && (
                                <select value={selectedTicket.status} onChange={e => updateStatus(e.target.value)} style={{ width: 'auto' }}>
                                    <option value="open">Abierto</option>
                                    <option value="in_progress">En Progreso</option>
                                    <option value="resolved">Resuelto</option>
                                    <option value="closed">Cerrado</option>
                                </select>
                            )}
                        </div>
                        <div style={{ fontSize: '0.9rem', opacity: 0.7, marginTop: '0.5rem' }}>
                            Por: {selectedTicket.user_email} | {selectedTicket.category} | {selectedTicket.priority}
                        </div>
                    </div>

                    <div className="chat-thread" style={{ maxHeight: '400px', overflowY: 'auto', marginBottom: '1rem' }}>
                        {selectedTicket.messages.map(m => (
                            <div key={m.id} className={`chat-message ${m.is_staff ? 'received' : 'sent'}`} style={{ alignSelf: m.is_staff ? 'flex-start' : 'flex-end', background: m.is_staff ? '#374151' : '#4f46e5' }}>
                                <div style={{ fontWeight: 'bold', fontSize: '0.7rem', marginBottom: '0.2rem' }}>{m.sender_email} <span style={{ fontWeight: 'normal', opacity: 0.6 }}>{new Date(m.created_at).toLocaleString()}</span></div>
                                <div>{m.body}</div>
                            </div>
                        ))}
                    </div>

                    {selectedTicket.status !== 'closed' && (
                        <div style={{ display: 'flex', gap: '0.5rem' }}>
                            <textarea value={replyBody} onChange={e => setReplyBody(e.target.value)} placeholder="Escribir respuesta..." style={{ flex: 1 }} />
                            <button className="btn btn-primary" onClick={sendReply} disabled={!replyBody}><Send size={18} /></button>
                        </div>
                    )}
                </div>
            )}


        </div>
    );
};

const ChatWidget = ({ token, currentUser, plan }) => {
    const [isOpen, setIsOpen] = useState(false);
    const [masterAdmin, setMasterAdmin] = useState(null);
    const [messages, setMessages] = useState([]);
    const [newMessage, setNewMessage] = useState('');
    const [loading, setLoading] = useState(false);

    useEffect(() => {
        if (token) {
            fetch(`${API_BASE}/admin/master-info`, { headers: { 'Authorization': `Bearer ${token}` } })
                .then(res => res.json())
                .then(data => { if (data.id) setMasterAdmin(data); })
                .catch(e => console.error("ChatWidget: no master", e));
        }
    }, [token]);

    useEffect(() => {
        if (isOpen && masterAdmin && token) {
            fetchMessages();
            const interval = setInterval(fetchMessages, 5000);
            return () => clearInterval(interval);
        }
    }, [isOpen, masterAdmin, token]);

    const fetchMessages = async () => {
        if (!masterAdmin || !token) return;
        try {
            const res = await fetch(`${API_BASE}/admin/chat/messages/${masterAdmin.id}`, {
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (res.ok) {
                const data = await res.json();
                setMessages(Array.isArray(data) ? data : []);
            }
        } catch (e) { }
    };

    const sendMessage = async () => {
        if (!newMessage.trim() || !masterAdmin || !token) return;
        setLoading(true);
        try {
            const res = await fetch(`${API_BASE}/admin/chat/send`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ receiver_id: masterAdmin.id, body: newMessage })
            });
            if (res.ok) {
                setNewMessage('');
                fetchMessages();
            }
        } catch (e) { }
        setLoading(false);
    };

    const isMaster = currentUser?.role === 'admin_master';
    if (!token || !currentUser || isMaster) return null;
    if (plan === 'free') return null;

    return (
        <div style={{ position: 'fixed', bottom: '2rem', right: '2rem', zIndex: 9999 }}>
            {!isOpen ? (
                <button
                    onClick={() => setIsOpen(true)}
                    className="btn btn-primary"
                    style={{ borderRadius: '50%', width: '60px', height: '60px', boxShadow: '0 10px 25px rgba(99, 102, 241, 0.4)', padding: 0, display: 'flex', justifyContent: 'center', alignItems: 'center' }}
                >
                    <MessageSquare size={28} />
                </button>
            ) : (
                <div className="glass-card" style={{ width: '350px', height: '450px', display: 'flex', flexDirection: 'column', overflow: 'hidden', boxShadow: '0 20px 40px rgba(0,0,0,0.3)', border: '1px solid var(--primary-color)', borderRadius: '16px' }}>
                    <div style={{ padding: '1rem', background: 'var(--primary-color)', color: 'white', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '0.8rem' }}>
                            <Shield size={18} />
                            <div>
                                <div style={{ fontWeight: 'bold', fontSize: '0.9rem' }}>Soporte Master</div>
                                <div style={{ fontSize: '0.7rem', opacity: 0.8 }}>En línea ahora</div>
                            </div>
                        </div>
                        <button onClick={() => setIsOpen(false)} style={{ background: 'none', border: 'none', color: 'white', cursor: 'pointer' }}><X size={20} /></button>
                    </div>
                    <div style={{ flex: 1, overflowY: 'auto', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.8rem', background: 'var(--bg-app)' }}>
                        {messages.length === 0 && <div style={{ textAlign: 'center', marginTop: '20%', opacity: 0.5, fontSize: '0.8rem' }}>¡Hola! Cuéntanos en qué podemos ayudarte. Escribe tu mensaje y el Administrador Maestro te responderá pronto.</div>}
                        {messages.map(msg => (
                            <div key={msg.id} style={{
                                alignSelf: msg.sender_id === currentUser.id ? 'flex-end' : 'flex-start',
                                background: msg.sender_id === currentUser.id ? 'var(--primary-color)' : 'var(--bg-surface)',
                                color: msg.sender_id === currentUser.id ? 'white' : 'var(--text-main)',
                                padding: '0.6rem 0.8rem',
                                borderRadius: '12px',
                                fontSize: '0.8rem',
                                maxWidth: '85%',
                                border: msg.sender_id === currentUser.id ? 'none' : '1px solid var(--border-color)',
                                boxShadow: '0 2px 5px rgba(0,0,0,0.1)'
                            }}>
                                {msg.body}
                                <div style={{ fontSize: '0.6rem', opacity: 0.5, textAlign: 'right', marginTop: '0.2rem' }}>
                                    {new Date(msg.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                                </div>
                            </div>
                        ))}
                    </div>
                    <div style={{ padding: '1rem', borderTop: '1px solid var(--border-color)', display: 'flex', gap: '0.5rem', background: 'var(--bg-surface)' }}>
                        <input value={newMessage} onChange={e => setNewMessage(e.target.value)} onKeyPress={e => e.key === 'Enter' && sendMessage()} placeholder="Escribe tu mensaje..." style={{ flex: 1, marginBottom: 0, fontSize: '0.8rem' }} />
                        <button onClick={sendMessage} className="btn btn-primary" disabled={loading || !newMessage.trim()} style={{ padding: '0.5rem 1rem' }}><Send size={18} /></button>
                    </div>
                </div>
            )}
        </div>
    );
};

const ForgotPasswordModal = ({ isOpen, onClose }) => {
    const [step, setStep] = useState(1);
    const [username, setUsername] = useState('');
    const [code, setCode] = useState('');
    const [newPassword, setNewPassword] = useState('');
    const [msg, setMsg] = useState('');
    const [err, setErr] = useState('');
    const [busy, setBusy] = useState(false);

    const requestCode = async (e) => {
        e.preventDefault();
        setBusy(true); setErr(''); setMsg('');
        try {
            const res = await fetch(`${API_BASE}/auth/forgot-password`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.detail || 'No se pudo enviar el código');
            setMsg(data.message || 'Si el correo existe, recibirás un código de 6 dígitos.');
            setStep(2);
        } catch (error) {
            setErr(error.message);
        } finally {
            setBusy(false);
        }
    };

    const confirmReset = async (e) => {
        e.preventDefault();
        setBusy(true); setErr(''); setMsg('');
        try {
            const res = await fetch(`${API_BASE}/auth/reset-password`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, code, new_password: newPassword })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.detail || 'Código inválido o expirado');
            setMsg(data.message || 'Contraseña actualizada. Ya puedes iniciar sesión.');
            setTimeout(() => { setStep(1); setCode(''); setNewPassword(''); onClose(); }, 1800);
        } catch (error) {
            setErr(error.message);
        } finally {
            setBusy(false);
        }
    };

    return (
        <Modal isOpen={isOpen} onClose={onClose} title="Recuperar Contraseña">
            <div style={{ padding: '0.5rem' }}>
                {err && <div style={{ background: 'rgba(239,68,68,0.12)', color: '#ef4444', padding: '0.75rem', borderRadius: '8px', marginBottom: '1rem', fontSize: '0.85rem' }}>{err}</div>}
                {msg && <div style={{ background: 'rgba(16,185,129,0.12)', color: '#10b981', padding: '0.75rem', borderRadius: '8px', marginBottom: '1rem', fontSize: '0.85rem' }}>{msg}</div>}
                {step === 1 ? (
                    <form onSubmit={requestCode}>
                        <p style={{ fontSize: '0.85rem', opacity: 0.75, marginBottom: '1rem' }}>
                            Ingresa tu correo registrado. Te enviaremos un código de verificación de 6 dígitos sin modificar tu contraseña actual hasta confirmarlo.
                        </p>
                        <label>Correo electrónico</label>
                        <input type="email" required value={username} onChange={e => setUsername(e.target.value)} placeholder="tu@correo.com" />
                        <button type="submit" className="btn btn-primary" style={{ width: '100%', justifyContent: 'center' }} disabled={busy}>
                            {busy ? 'Enviando...' : 'Enviar código de verificación'}
                        </button>
                    </form>
                ) : (
                    <form onSubmit={confirmReset}>
                        <label>Código de 6 dígitos</label>
                        <input type="text" maxLength={6} required value={code} onChange={e => setCode(e.target.value)} placeholder="000000" />
                        <label>Nueva contraseña (mínimo 6 caracteres)</label>
                        <input type="password" minLength={6} required value={newPassword} onChange={e => setNewPassword(e.target.value)} placeholder="Nueva contraseña" />
                        <div style={{ display: 'flex', gap: '0.5rem' }}>
                            <button type="button" className="btn btn-secondary" onClick={() => setStep(1)} disabled={busy}>Volver</button>
                            <button type="submit" className="btn btn-primary" style={{ flex: 1, justifyContent: 'center' }} disabled={busy}>
                                {busy ? 'Actualizando...' : 'Restablecer contraseña'}
                            </button>
                        </div>
                    </form>
                )}
            </div>
        </Modal>
    );
};

const ChangePasswordModal = ({ isOpen, token, onClose }) => {
    const [oldPassword, setOldPassword] = useState('');
    const [newPassword, setNewPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [err, setErr] = useState('');
    const [busy, setBusy] = useState(false);

    const submit = async (e) => {
        e.preventDefault();
        setErr('');
        if (newPassword.length < 6) { setErr('La contraseña debe tener al menos 6 caracteres'); return; }
        if (newPassword !== confirmPassword) { setErr('Las contraseñas no coinciden'); return; }
        setBusy(true);
        try {
            const res = await fetch(`${API_BASE}/auth/change-password`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Authorization': `Bearer ${token}` },
                body: JSON.stringify({ old_password: oldPassword, new_password: newPassword })
            });
            const data = await res.json().catch(() => ({}));
            if (!res.ok) throw new Error(data.detail || 'No se pudo actualizar la contraseña');
            const stored = JSON.parse(localStorage.getItem('user') || '{}');
            stored.must_change_password = false;
            localStorage.setItem('user', JSON.stringify(stored));
            setOldPassword(''); setNewPassword(''); setConfirmPassword('');
            onClose();
        } catch (error) {
            setErr(error.message);
        } finally {
            setBusy(false);
        }
    };

    return (
        <Modal isOpen={isOpen} onClose={onClose} title="Actualiza tu Contraseña">
            <form onSubmit={submit} style={{ padding: '0.5rem' }}>
                <p style={{ fontSize: '0.85rem', opacity: 0.8, marginBottom: '1rem' }}>
                    Por seguridad, debes cambiar tu contraseña temporal antes de continuar.
                </p>
                {err && <div style={{ background: 'rgba(239,68,68,0.12)', color: '#ef4444', padding: '0.75rem', borderRadius: '8px', marginBottom: '1rem', fontSize: '0.85rem' }}>{err}</div>}
                <label>Contraseña actual / temporal</label>
                <input type="password" required value={oldPassword} onChange={e => setOldPassword(e.target.value)} />
                <label>Nueva contraseña</label>
                <input type="password" minLength={6} required value={newPassword} onChange={e => setNewPassword(e.target.value)} />
                <label>Confirmar nueva contraseña</label>
                <input type="password" minLength={6} required value={confirmPassword} onChange={e => setConfirmPassword(e.target.value)} />
                <button type="submit" className="btn btn-primary" style={{ width: '100%', justifyContent: 'center' }} disabled={busy}>
                    {busy ? 'Guardando...' : 'Guardar nueva contraseña'}
                </button>
            </form>
        </Modal>
    );
};

export default App;
