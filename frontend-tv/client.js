/* ==========================================================================
   VScreenS TV Client 3.0
   Experiencia de señalización: video, sidebar rotativa, ticker y alertas.
   ========================================================================== */

(function () {
    "use strict";

    /* ---------------------------------------------------------------------
       Configuración y estado
       --------------------------------------------------------------------- */

    var VSCREENS_TV_VERSION = "5.9";
    var API_URL = window.VSCREENS_API_URL || "https://vscreens-api.inverpave.com";
    var params = new URLSearchParams(window.location.search);
    var previewCompanyId = params.get("preview") || params.get("company");
    var previewToken = params.get("pt") || params.get("token") || "";
    var DEVICE_KEY = "device_uuid";
    var CACHE_KEY = "vscreens_last_config";

    var state = {
        uuid: getDeviceUuid(),
        config: null,
        lastUpdated: null,
        pollTimer: null,
        clockOffsetMs: 0,
        sidebarSlides: [],
        slideIndex: 0,
        slideTimer: null,
        menuTimer: null,
        tickerTimer: null,
        ytRelatedQueue: [],
        alertTimer: null,
        activeAlertId: null,
        queue: [],
        queueSignature: "",
        manualOverride: null,
        overrideTimer: null,
        cueTimer: null,
        cuedId: null,
        driveTimer: null,
        preloadTimer: null,
        ytPreloader: null,
        ytPreloaderReady: false,
        scheduledLastPlayed: {},
        scheduledQueue: [],
        scheduledBlockQueue: [],
        scheduledIndex: 0,
        scheduledTimer: null,
        inScheduled: false,
        scheduledResumeIndex: 0,
        scheduledResumePos: 0,
        sidebarSignature: "",
        lastPlaylist: [],
        lastScheduled: [],
        videoIndex: 0,
        failedVideos: {},
        reportedErrors: {},
        failedRetryTimer: null,
        audioAutoEq: true,
        audioPreamp: 100,
        audioEqLow: 0,
        audioEqMid: 2,
        audioEqHigh: 1,
        audioPipeline: null,
        toastTimer: null,
        player: null,
        playerReady: false,
        playerLoading: false,
        playerFresh: false,
        currentItem: null,
        currentKind: null,
        muted: false,
        priorityReturnItem: null,
        inPriority: false,
        priorityUrl: null,
        pingTimer: null,
        fallbackTimer: null,
        fallbackIndex: 0,
        soundHideTimer: null,
        adTimer: null,
        lastPingAt: 0
    };

    /* ---------------------------------------------------------------------
       Utilidades
       --------------------------------------------------------------------- */

    function $(id) {
        return document.getElementById(id);
    }

    function parseJson(value, fallback) {
        if (value === null || value === undefined || value === "") return fallback;
        if (typeof value === "object") return value;
        try {
            return JSON.parse(value);
        } catch (err) {
            return fallback;
        }
    }

    function pad2(value) {
        value = String(value);
        return value.length < 2 ? "0" + value : value;
    }

    function getDeviceUuid() {
        var uuid = null;
        try {
            uuid = window.localStorage.getItem(DEVICE_KEY);
        } catch (err) {
            uuid = null;
        }
        if (!uuid) {
            if (window.crypto && typeof window.crypto.randomUUID === "function") {
                uuid = window.crypto.randomUUID();
            } else {
                uuid = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) {
                    var r = (Math.random() * 16) | 0;
                    var v = c === "x" ? r : (r & 0x3) | 0x8;
                    return v.toString(16);
                });
            }
            try {
                window.localStorage.setItem(DEVICE_KEY, uuid);
            } catch (err) {
                /* almacenamiento no disponible en algunos televisores */
            }
        }
        return uuid;
    }

    function isYoutubeUrl(url) {
        return typeof url === "string" && /youtube\.com|youtu\.be/i.test(url);
    }

    function extractYoutubeId(url) {
        if (!url) return null;
        var value = String(url).trim();
        if (/^[a-zA-Z0-9_-]{11}$/.test(value)) return value;
        var match = value.match(/(?:youtube\.com\/(?:[^\/]+\/.+\/|(?:v|e(?:mbed)?|shorts|live)\/|.*[?&]v=)|youtu\.be\/)([^"&?\/\s]{11})/);
        return match ? match[1] : null;
    }

    function extractDriveId(url) {
        if (!url) return null;
        var value = String(url).trim();
        if (!/drive\.google\.com|docs\.google\.com/i.test(value)) return null;
        var match = value.match(/(?:\/d\/|id=|open\?id=)([-\w]{15,})/) || value.match(/([-\w]{25,})/);
        return match && match[1] ? match[1] : null;
    }

    function driveToDirect(url) {
        if (!url) return url;
        var id = extractDriveId(url);
        if (id) {
            return API_URL + "/media/drive/" + id;
        }
        return url;
    }

    function driveToImage(url) {
        if (!url) return url;
        if (!/drive\.google\.com|docs\.google\.com/i.test(url)) return url;
        var match = url.match(/(?:\/d\/|id=|open\?id=)([-\w]{15,})/) || url.match(/([-\w]{25,})/);
        if (match && match[1]) {
            return "https://lh3.googleusercontent.com/d/" + match[1] + "=w1200";
        }
        return url;
    }

    function absoluteUrl(url) {
        if (!url) return "";
        if (/^(https?:|data:|blob:)/i.test(url)) return url;
        if (url.charAt(0) === "/") return API_URL + url;
        return API_URL + "/" + url.replace(/^\.?\//, "");
    }

    function contrastColor(hex) {
        if (!hex || typeof hex !== "string") return "#ffffff";
        var value = hex.replace("#", "");
        if (value.length === 3) {
            value = value.charAt(0) + value.charAt(0) + value.charAt(1) + value.charAt(1) + value.charAt(2) + value.charAt(2);
        }
        if (!/^[0-9a-f]{6}$/i.test(value)) return "#ffffff";
        var r = parseInt(value.substr(0, 2), 16);
        var g = parseInt(value.substr(2, 2), 16);
        var b = parseInt(value.substr(4, 2), 16);
        var yiq = (r * 299 + g * 587 + b * 114) / 1000;
        return yiq >= 150 ? "#08111f" : "#ffffff";
    }

    function formatNumber(value, decimals) {
        var number = Number(value);
        if (!isFinite(number)) return "—";
        try {
            return number.toLocaleString("es-VE", {
                minimumFractionDigits: decimals,
                maximumFractionDigits: decimals
            });
        } catch (err) {
            return number.toFixed(decimals);
        }
    }

    function isPriceText(value) {
        return typeof value === "string" && /(^|\s)(\$|bs\.?|usd|precio)/i.test(value) && /\d/.test(value);
    }

    /* ---------------------------------------------------------------------
       Relojes y fecha
       --------------------------------------------------------------------- */

    var DAYS_SHORT = ["DOM", "LUN", "MAR", "MIÉ", "JUE", "VIE", "SÁB"];
    var DAYS_LONG = ["DOMINGO", "LUNES", "MARTES", "MIÉRCOLES", "JUEVES", "VIERNES", "SÁBADO"];
    var MONTHS_SHORT = ["ENE", "FEB", "MAR", "ABR", "MAY", "JUN", "JUL", "AGO", "SEP", "OCT", "NOV", "DIC"];
    var MONTHS_LONG = ["ENERO", "FEBRERO", "MARZO", "ABRIL", "MAYO", "JUNIO", "JULIO", "AGOSTO", "SEPTIEMBRE", "OCTUBRE", "NOVIEMBRE", "DICIEMBRE"];

    function updateClocks() {
        var now = new Date(Date.now() + (state.clockOffsetMs || 0));
        var time = pad2(now.getHours()) + ":" + pad2(now.getMinutes());
        var sideClock = $("side-clock");
        var bottomTime = $("bottom-time");
        var bottomDay = $("bottom-day");
        var topDate = $("topbar-date");

        if (sideClock) sideClock.textContent = time;
        if (bottomTime) bottomTime.textContent = time;
        if (bottomDay) {
            bottomDay.textContent = DAYS_SHORT[now.getDay()] + " · " + pad2(now.getDate()) + " " + MONTHS_SHORT[now.getMonth()];
        }
        if (topDate) {
            topDate.textContent = DAYS_LONG[now.getDay()] + ", " + now.getDate() + " DE " + MONTHS_LONG[now.getMonth()] + " " + now.getFullYear();
        }
    }

    /* ---------------------------------------------------------------------
       Carga de configuración (con caché offline y timer único)
       --------------------------------------------------------------------- */

    function configUrl() {
        var base = previewCompanyId
            ? API_URL + "/companies/" + encodeURIComponent(previewCompanyId) + "/preview-config" +
              (previewToken ? "?pt=" + encodeURIComponent(previewToken) : "")
            : API_URL + "/devices/" + encodeURIComponent(state.uuid) + "/config";
        return base + (base.indexOf("?") === -1 ? "?" : "&") + "_t=" + Date.now();
    }

    function schedulePoll(ms) {
        if (state.pollTimer) {
            window.clearTimeout(state.pollTimer);
            state.pollTimer = null;
        }
        state.pollTimer = window.setTimeout(fetchConfig, ms || 10000);
    }

    function loadCachedConfig() {
        if (previewCompanyId) return null;
        try {
            var raw = localStorage.getItem(CACHE_KEY);
            return raw ? JSON.parse(raw) : null;
        } catch (e) {
            return null;
        }
    }

    function saveCachedConfig(data) {
        if (previewCompanyId || !data) return;
        try {
            localStorage.setItem(CACHE_KEY, JSON.stringify(data));
        } catch (e) { /* quota */ }
    }

    function fetchConfig() {
        if (state.pollTimer) {
            window.clearTimeout(state.pollTimer);
            state.pollTimer = null;
        }
        var url = configUrl();
        var controller = typeof AbortController !== "undefined" ? new AbortController() : null;
        var abortTimer = controller ? window.setTimeout(function () { controller.abort(); }, 15000) : null;

        fetch(url, { cache: "no-store", signal: controller ? controller.signal : undefined })
            .then(function (response) {
                var srvDate = response.headers && response.headers.get("Date");
                if (srvDate) {
                    var parsed = Date.parse(srvDate);
                    if (isFinite(parsed)) state.clockOffsetMs = parsed - Date.now();
                }
                if (response.status === 404) {
                    if (!previewCompanyId) {
                        try { localStorage.removeItem(CACHE_KEY); } catch (e) { }
                        var fallbackSub = $("fallback-sub");
                        if (fallbackSub) fallbackSub.textContent = "Contenido en reproducción";
                        showRegistration();
                    }
                    return null;
                }
                if (!response.ok) throw new Error("HTTP " + response.status);
                return response.json();
            })
            .then(function (data) {
                if (!data) return;
                saveCachedConfig(data);
                if (data.last_updated && data.last_updated === state.lastUpdated) {
                    handlePing(data);
                    return;
                }
                state.lastUpdated = data.last_updated || null;
                applyConfig(data, false);
            })
            .catch(function (error) {
                if (!state.config && !previewCompanyId) {
                    var cached = loadCachedConfig();
                    if (cached) {
                        console.info("VScreenS: cargando configuración desde caché offline");
                        applyConfig(cached, true);
                    } else {
                        var fallbackSub = $("fallback-sub");
                        if (fallbackSub) fallbackSub.textContent = "Reconectando con VScreenS…";
                        showRegistration("Sin conexión con el servidor. Reintentando…");
                    }
                }
                console.warn("VScreenS config error:", error);
            })
            .then(function () {
                if (abortTimer) window.clearTimeout(abortTimer);
                schedulePoll(10000);
            });
    }

    /* ---------------------------------------------------------------------
       Aplicación de configuración
       --------------------------------------------------------------------- */

    function applyConfig(data, force) {
        state.config = data;

        var design = parseJson(data.design_settings, {}) || {};
        var sidebarItems = parseJson(data.sidebar_content, []) || [];
        var bottom = parseJson(data.bottom_bar_content, {}) || {};
        var playlist = parseJson(data.video_playlist, []) || [];
        var scheduled = parseJson(data.scheduled_videos, []) || [];
        var menus = parseJson(data.menus, []) || [];

        if (data.is_active === false && !previewCompanyId) {
            showSuspended(data.error);
            return;
        }

        hideOverlay("kill-switch");

        applyTheme(data, design);
        applyAudioSettings(design);
        applyBrand(data, design);
        buildSidebar(sidebarItems, menus, design);
        buildOdooWidget(data.odoo_widget);
        buildTicker(bottom, data, design);
        buildQueue(playlist, scheduled, data);
        handlePriority(data.priority_content_url || null);
        handleAlert(data.active_alert);
        handlePing(data);

        var ytTrigger = $("yt-search-trigger");
        if (ytTrigger) {
            ytTrigger.classList.toggle("hidden", !data.allow_youtube_control);
        }
        if (!data.allow_youtube_control) {
            clearYoutubeOverride();
        }

        var splash = $("splash");
        if (splash) splash.classList.add("is-hidden");

        var fallbackSub = $("fallback-sub");
        if (fallbackSub) fallbackSub.textContent = "Contenido en reproducción";

        if (force) {
            state.lastUpdated = data.last_updated || state.lastUpdated;
        }
    }

    function applyTheme(data, design) {
        var app = $("tv-app");
        var root = document.documentElement;

        root.style.setProperty("--vs-primary", data.primary_color || "#12233d");
        root.style.setProperty("--vs-secondary", data.secondary_color || "#c8ff00");
        root.style.setProperty("--vs-accent", data.accent_color || "#ff6b35");
        root.style.setProperty("--vs-highlight", data.secondary_color || "#c8ff00");

        if (app) {
            var preset = (design.theme_preset && design.theme_preset !== "default") ? " theme-" + design.theme_preset : "";
            app.className = "tv-app " + (data.layout_type || "layout-a") + preset;
        }

        if (design.safety_margin !== undefined && design.safety_margin !== null && design.safety_margin !== "") {
            root.style.setProperty("--safe", Number(design.safety_margin) + "vw");
        } else {
            root.style.setProperty("--safe", "clamp(14px, 2vw, 34px)");
        }

        if (design.sidebar_width) {
            root.style.setProperty("--sidebar-w", Number(design.sidebar_width) + "vw");
        }

        if (design.bottom_bar_height) {
            var bbHeight = Number(design.bottom_bar_height);
            root.style.setProperty("--bottom-h", bbHeight + "vh");
            if (design.bottom_bar_auto_font !== false) {
                var bbScale = Math.max(0.65, Math.min(1.35, bbHeight / 10));
                root.style.setProperty("--bottom-font-scale", bbScale.toFixed(3));
            } else {
                root.style.setProperty("--bottom-font-scale", "1");
            }
        } else {
            root.style.setProperty("--bottom-font-scale", "1");
        }

        var bottomBar = $("bottom-bar");
        if (bottomBar) {
            var bbImg = design.bottom_bar_bg_image ? driveToImage(design.bottom_bar_bg_image) : "";
            if (bbImg) {
                bottomBar.style.backgroundImage = "linear-gradient(90deg, rgba(4,8,15,0.72), rgba(4,8,15,0.82)), url(\"" + bbImg + "\")";
                bottomBar.style.backgroundSize = "cover";
                bottomBar.style.backgroundPosition = "center";
            } else {
                bottomBar.style.backgroundImage = "";
                bottomBar.style.background = design.bottom_bar_bg || "";
            }
            bottomBar.style.color = design.bottom_bar_text || "";
            bottomBar.style.borderTop = design.bottom_bar_border === false ? "none" : "";
        }

        var sidebar = $("sidebar");
        if (sidebar) {
            var bg = design.sidebar_bg_image ? driveToImage(design.sidebar_bg_image) : "";
            if (bg) {
                sidebar.style.backgroundImage = "linear-gradient(180deg, rgba(4,8,15,0.58) 0%, rgba(4,8,15,0.9) 72%, rgba(4,8,15,0.97) 100%), url(\"" + bg + "\")";
                sidebar.style.backgroundSize = "cover";
                sidebar.style.backgroundPosition = "center";
            } else {
                sidebar.style.backgroundImage = "";
            }
            sidebar.classList.remove("effect-glass-3d", "effect-neon-glow", "effect-deep-shadow");
            if (design.sidebar_effect === "glass_3d") sidebar.classList.add("effect-glass-3d");
            if (design.sidebar_effect === "neon_glow") sidebar.classList.add("effect-neon-glow");
            if (design.sidebar_effect === "deep_shadow") sidebar.classList.add("effect-deep-shadow");
        }
    }

    function applyBrand(data, design) {
        var nameEl = $("company-name");
        if (nameEl) {
            nameEl.textContent = data.name || "VScreenS";
            nameEl.style.fontFamily = design.name_font || "";
            nameEl.style.fontSize = design.name_size || "";
            nameEl.style.color = design.name_color || "";
            nameEl.style.fontWeight = design.name_weight || "";
            window.requestAnimationFrame(function () { fitBrandText(nameEl); });
        }

        var kicker = $("side-kicker");
        if (kicker) {
            kicker.textContent = (data.sidebar_header_value || "CONTENIDO DESTACADO").toString().toUpperCase();
        }

        var logo = $("side-logo");
        if (logo) {
            var logoUrl = design.sidebar_bottom_logo || data.logo_url || "";
            if (logoUrl) {
                logo.src = absoluteUrl(driveToImage(logoUrl));
                logo.onerror = function () {
                    logo.onerror = null;
                    logo.src = "vscreens_icon.png";
                };
            } else {
                logo.src = "vscreens_icon.png";
            }
            if (design.sidebar_bottom_logo_size) {
                var size = Math.max(40, Math.min(100, Number(design.sidebar_bottom_logo_size)));
                logo.style.width = size + "%";
                logo.style.height = size + "%";
            }
        }

        var fallbackTitle = $("fallback-title");
        if (fallbackTitle) fallbackTitle.textContent = data.name || "VScreenS";

        var bcvPill = $("bcv-pill");
        if (bcvPill) {
            bcvPill.classList.toggle("hidden", design.show_bcv === false || !data.bcv_rate);
        }

        var subEl = document.querySelector(".side-brand-sub");
        if (subEl) {
            var subText = design.side_subtitle !== undefined && design.side_subtitle !== null
                ? String(design.side_subtitle).trim()
                : "PANTALLAS PUBLI-INTELIGENTES";
            subEl.textContent = subText;
            subEl.classList.toggle("hidden", !subText);
        }

        var sideFooter = document.querySelector(".side-footer");
        if (sideFooter) {
            sideFooter.classList.toggle("hidden", design.show_side_footer === false);
            sideFooter.classList.remove("footer-anim-marquee", "footer-anim-pulse", "footer-anim-fade_slide", "footer-anim-none");
            sideFooter.classList.add("footer-anim-" + (design.side_footer_animation || "marquee"));
        }
        var sideFooterText = document.querySelector(".side-footer-text");
        if (sideFooterText) {
            var footerTxt = design.side_footer_text !== undefined && design.side_footer_text !== null && String(design.side_footer_text).trim() !== ""
                ? String(design.side_footer_text)
                : "VScreenS · Señalización inteligente";
            sideFooterText.textContent = footerTxt;
        }
        var sideClock = $("side-clock");
        if (sideClock) {
            sideClock.classList.toggle("hidden", design.show_side_clock !== true);
        }
        var bottomClock = document.querySelector(".bottom-clock");
        if (bottomClock) {
            bottomClock.classList.toggle("hidden", design.show_bottom_clock === false);
        }
        var topDate = $("topbar-date");
        if (topDate) {
            topDate.classList.toggle("hidden", design.show_topbar_date === false);
        }
        var liveBadge = document.querySelector(".live-badge");
        if (liveBadge) {
            liveBadge.classList.toggle("hidden", design.show_live_badge === false);
        }
        var sideCounter = $("side-counter");
        if (sideCounter) {
            sideCounter.classList.toggle("hidden", design.show_slide_counter !== true);
        }
    }

    function fitBrandText(el) {
        if (!el || !el.parentElement) return;
        var maxW = el.parentElement.clientWidth;
        if (!maxW || maxW < 40) return;
        var computed = window.getComputedStyle(el);
        var size = parseFloat(computed.fontSize) || 20;
        var minSize = 11;
        while (el.scrollWidth > maxW && size > minSize) {
            size -= 0.8;
            el.style.fontSize = size + "px";
        }
    }

    /* ---------------------------------------------------------------------
       Barra lateral
       --------------------------------------------------------------------- */

    function buildSlides(items) {
        var slides = [];
        var i = 0;
        while (i < items.length) {
            var item = items[i];
            if (typeof item === "string") item = { type: "text", value: item };
            if (!item || typeof item !== "object") {
                i += 1;
                continue;
            }

            if (item.type === "image") {
                slides.push({
                    kind: "image",
                    image: item.value,
                    caption: item.caption || "",
                    eyebrow: item.eyebrow || "",
                    index: i
                });
                i += 1;
                continue;
            }

            var value = item.value !== undefined ? item.value : item.text;
            if (!value) {
                i += 1;
                continue;
            }

            var next = items[i + 1];
            if (typeof next === "string") next = { type: "text", value: next };

            var slide = {
                kind: "text",
                title: String(value),
                titleColor: item.color || null,
                sub: "",
                subColor: null,
                price: "",
                priceColor: null,
                imageUrl: item.image_url || item.image || "",
                eyebrow: item.eyebrow || (item.label && item.label !== value ? String(item.label) : ""),
                fontFamily: item.font_family || "",
                weight: item.weight || "",
                index: i
            };

            if (next && typeof next === "object" && next.type !== "image" && (next.value || next.text)) {
                var nextValue = String(next.value !== undefined ? next.value : next.text);
                if (!slide.imageUrl && (next.image_url || next.image)) {
                    slide.imageUrl = next.image_url || next.image;
                }
                if (isPriceText(nextValue)) {
                    slide.price = nextValue;
                    slide.priceColor = next.color || null;
                } else if (isPriceText(value)) {
                    slide.price = String(value);
                    slide.priceColor = item.color || null;
                    slide.title = nextValue;
                    slide.titleColor = next.color || null;
                    slide.sub = "";
                } else {
                    slide.sub = nextValue;
                    slide.subColor = next.color || null;
                }
                i += 2;
            } else {
                if (isPriceText(value)) {
                    slide.price = String(value);
                    slide.priceColor = item.color || null;
                    slide.title = "";
                }
                i += 1;
            }

            if (!slide.title && !slide.price) {
                continue;
            }
            slides.push(slide);
        }
        return slides;
    }

    function buildSidebar(items, menus, design) {
        var nextSlides = buildSlides(items);
        if (!nextSlides.length) {
            nextSlides = [{
                kind: "text",
                title: "Bienvenidos",
                titleColor: null,
                sub: state.config ? state.config.name : "VScreenS",
                subColor: null,
                eyebrow: "VScreenS",
                price: "",
                index: 0
            }];
        }

        var anim = (design && design.sidebar_animation) || "slide_up";
        var fscale = (design && design.sidebar_font_scale) || "normal";
        var noFrame = design && design.show_card_frame === false ? "0" : "1";
        var sig = JSON.stringify([nextSlides, anim, fscale, noFrame]);
        if (sig === state.sidebarSignature && state.sidebarSlides.length) {
            buildMenu(menus, design);
            return;
        }
        state.sidebarSignature = sig;
        state.sidebarSlides = nextSlides;

        var stage = $("side-stage");
        if (stage) {
            stage.classList.remove("anim-fade", "anim-slide_up", "anim-slide_left", "anim-zoom", "anim-none");
            if (anim !== "slide_up") stage.classList.add("anim-" + anim);

            stage.classList.remove("font-scale-compact", "font-scale-normal", "font-scale-large");
            stage.classList.add("font-scale-" + fscale);
        }

        state.slideIndex = 0;
        renderSlide(true);
        startSlideRotation(design);

        buildMenu(menus, design);
    }

    function renderSlide(initial) {
        var stage = $("side-stage");
        if (!stage) return;
        var slides = state.sidebarSlides;
        if (!slides.length) return;

        var slide = slides[state.slideIndex % slides.length];
        var design = (state.config && parseJson(state.config.design_settings, {})) || {};
        var noFrame = design.show_card_frame === false ? " no-frame" : "";
        var card = document.createElement("article");
        card.className = "promo-card" + noFrame + (initial ? " is-entering" : " is-entering");

        if (slide.kind === "image") {
            var cover = document.createElement("img");
            cover.className = "promo-image-cover";
            cover.alt = "";
            cover.src = absoluteUrl(driveToImage(slide.image));
            cover.onerror = function () {
                cover.style.display = "none";
            };
            card.appendChild(cover);

            var overlay = document.createElement("div");
            overlay.className = "promo-overlay";
            card.appendChild(overlay);

            if (slide.eyebrow) {
                var eyebrowImg = document.createElement("div");
                eyebrowImg.className = "promo-eyebrow";
                eyebrowImg.textContent = slide.eyebrow;
                card.appendChild(eyebrowImg);
            }

            if (slide.caption) {
                var caption = document.createElement("div");
                caption.className = "promo-title";
                caption.textContent = slide.caption;
                card.appendChild(caption);
            }
        } else {
            var eyebrow = document.createElement("div");
            eyebrow.className = "promo-eyebrow";
            eyebrow.textContent = slide.eyebrow || "DESTACADO";
            card.appendChild(eyebrow);

            if (slide.title) {
                var title = document.createElement("h2");
                title.className = "promo-title";
                title.textContent = slide.title;
                if (slide.titleColor) title.style.color = slide.titleColor;
                if (slide.fontFamily) title.style.fontFamily = slide.fontFamily;
                if (slide.weight) title.style.fontWeight = slide.weight;
                card.appendChild(title);
            }

            if (slide.sub) {
                var sub = document.createElement("p");
                sub.className = "promo-sub";
                sub.textContent = slide.sub;
                if (slide.subColor) sub.style.color = slide.subColor;
                card.appendChild(sub);
            }

            if (slide.price) {
                var price = document.createElement("div");
                price.className = "promo-price";
                price.textContent = slide.price;
                if (slide.priceColor) price.style.color = slide.priceColor;
                card.appendChild(price);
            }

            if (slide.imageUrl) {
                var imgWrap = document.createElement("div");
                imgWrap.className = "promo-inline-image-wrap";
                var imgEl = document.createElement("img");
                imgEl.className = "promo-inline-image";
                imgEl.alt = slide.title || "";
                imgEl.src = absoluteUrl(driveToImage(slide.imageUrl));
                imgEl.onerror = function () {
                    imgWrap.style.display = "none";
                };
                imgWrap.appendChild(imgEl);
                card.appendChild(imgWrap);
            }
        }

        var existing = stage.querySelectorAll(".promo-card");
        if (initial) {
            for (var p = 0; p < existing.length; p++) {
                if (existing[p].parentNode) existing[p].parentNode.removeChild(existing[p]);
            }
        } else if (existing.length) {
            for (var q = 0; q < existing.length; q++) {
                (function (prev) {
                    if (!prev.classList.contains("is-leaving")) {
                        prev.classList.add("is-leaving");
                        window.setTimeout(function () {
                            if (prev.parentNode) prev.parentNode.removeChild(prev);
                        }, 340);
                    }
                })(existing[q]);
            }
        }

        stage.appendChild(card);

        var counterEl = $("side-counter");
        if (counterEl) {
            counterEl.textContent = pad2((state.slideIndex % slides.length) + 1) + " / " + pad2(slides.length);
        }
    }

    function startSlideRotation(design) {
        if (state.slideTimer) window.clearInterval(state.slideTimer);
        var configured = Number((state.config && state.config.pause_duration) || 10);
        var seconds = Math.max(7, Math.min(45, configured));
        state.slideTimer = window.setInterval(function () {
            if (state.sidebarSlides.length <= 1) return;
            state.slideIndex = (state.slideIndex + 1) % state.sidebarSlides.length;
            renderSlide(false);
        }, seconds * 1000);
    }

    function createMenuRow(item) {
        var row = document.createElement("div");
        row.className = "menu-row";

        var name = document.createElement("span");
        name.className = "menu-name";
        name.textContent = item.name || item.title;
        row.appendChild(name);

        var dots = document.createElement("span");
        dots.className = "menu-dots";
        row.appendChild(dots);

        var price = document.createElement("span");
        price.className = "menu-price";
        var amount = Number(item.price);
        price.textContent = isFinite(amount) && amount > 0 ? "$" + formatNumber(amount, 2) : "";
        row.appendChild(price);

        return row;
    }

    function buildMenu(menus, design) {
        var container = $("side-menu");
        if (!container) return;
        if (state.menuTimer) {
            window.clearInterval(state.menuTimer);
            state.menuTimer = null;
        }
        container.innerHTML = "";
        container.classList.remove("menu-mode-rotate", "menu-mode-marquee", "menu-mode-static");

        if (design && design.show_side_menu === false) {
            container.classList.add("hidden");
            return;
        }

        var valid = Array.isArray(menus) ? menus.filter(function (item) {
            return item && (item.name || item.title);
        }) : [];

        if (!valid.length) {
            container.classList.add("hidden");
            return;
        }

        container.classList.remove("hidden");
        var mode = (design && design.side_menu_animation) || "rotate";

        if (mode === "marquee_vertical") {
            container.classList.add("menu-mode-marquee");
            var track = document.createElement("div");
            track.className = "side-menu-marquee-track";
            valid.forEach(function (item) { track.appendChild(createMenuRow(item)); });
            valid.forEach(function (item) { track.appendChild(createMenuRow(item)); });
            container.appendChild(track);
            return;
        }

        if (mode === "rotate") {
            container.classList.add("menu-mode-rotate");
            var pageSize = 4;
            var offset = 0;
            var renderPage = function () {
                container.innerHTML = "";
                var slice = [];
                for (var idx = 0; idx < Math.min(pageSize, valid.length); idx += 1) {
                    slice.push(valid[(offset + idx) % valid.length]);
                }
                slice.forEach(function (item) { container.appendChild(createMenuRow(item)); });
            };
            renderPage();
            if (valid.length > 1) {
                var sec = Math.max(6, Math.min(30, Number((state.config && state.config.pause_duration) || 8)));
                state.menuTimer = window.setInterval(function () {
                    offset = (offset + (valid.length > pageSize ? pageSize : 1)) % valid.length;
                    renderPage();
                }, sec * 1000);
            }
            return;
        }

        container.classList.add("menu-mode-static");
        valid.slice(0, 5).forEach(function (item) {
            container.appendChild(createMenuRow(item));
        });
    }

    /* ---------------------------------------------------------------------
       Ticker y barra inferior
       --------------------------------------------------------------------- */

    function buildOdooWidget(widget) {
        var root = $("odoo-widget");
        if (!root) return;
        root.innerHTML = "";
        if (!widget || !widget.enabled || !Array.isArray(widget.records) || !widget.records.length) {
            root.classList.add("hidden");
            return;
        }
        root.classList.remove("hidden");
        if (widget.color) root.style.borderLeftColor = widget.color;

        var title = document.createElement("div");
        title.className = "odoo-widget-title";
        var icon = document.createElement("i");
        icon.className = "fa " + (widget.icon || "fa-file-text");
        if (widget.color) icon.style.color = widget.color;
        title.appendChild(icon);
        title.appendChild(document.createTextNode(widget.label || "Odoo"));
        root.appendChild(title);

        widget.records.slice(0, 8).forEach(function (record) {
            var row = document.createElement("div");
            row.className = "odoo-widget-row";
            var name = document.createElement("span");
            name.textContent = record.title || "";
            row.appendChild(name);
            var values = Array.isArray(record.values) ? record.values : [];
            if (values.length) {
                var value = document.createElement("span");
                value.textContent = values.map(function (v) { return v.value; }).filter(Boolean).join(" · ");
                row.appendChild(value);
            }
            if (record.url) {
                row.addEventListener("click", function () {
                    window.open(record.url, "_blank", "noopener");
                });
            }
            root.appendChild(row);
        });
    }

    function buildTicker(bottom, data, design) {
        var track = $("ticker-track");
        if (!track) return;
        track.innerHTML = "";

        var items = [];
        var messages = bottom && Array.isArray(bottom.messages) ? bottom.messages : [];
        if (messages.length) {
            messages.forEach(function (message) {
                if (message) items.push(String(message));
            });
        } else if (bottom && bottom.static) {
            items.push(String(bottom.static));
        }

        if (!items.length) {
            items.push("Bienvenidos a " + (data.name || "VScreenS"));
        }

        if (data.bcv_rate && design.show_bcv !== false) {
            items.push("Tasa BCV: Bs. " + formatNumber(data.bcv_rate, 2));
        }

        var showSocialInTicker = !design || design.show_social_in_ticker !== false;
        var whatsapp = bottom.whatsapp_active === false ? "" : (bottom.whatsapp || data.whatsapp);
        var instagram = bottom.instagram_active === false ? "" : (bottom.instagram || data.instagram);
        var facebook = bottom.facebook_active === false ? "" : (bottom.facebook || data.facebook);
        var tiktok = bottom.tiktok_active === false ? "" : (bottom.tiktok || data.tiktok);
        var phone = bottom.phone_active === false ? "" : data.phone;

        if (showSocialInTicker) {
            if (whatsapp) items.push("WhatsApp: " + whatsapp);
            if (instagram) items.push("Instagram: @" + String(instagram).replace(/^@/, ""));
            if (facebook) items.push("Facebook: " + facebook);
            if (tiktok) items.push("TikTok: @" + String(tiktok).replace(/^@/, ""));
            if (phone && String(phone) !== String(whatsapp || "")) items.push("Teléfono: " + phone);
        }

        var itemStyle = {};
        if (bottom && bottom.color) itemStyle.color = bottom.color;
        if (design && design.ticker_color) itemStyle.color = design.ticker_color;
        if (bottom && bottom.font_size) itemStyle.fontSize = bottom.font_size;
        if (design && design.ticker_font) itemStyle.fontFamily = design.ticker_font;

        items.forEach(function (text) {
            var el = document.createElement("span");
            el.className = "ticker-item";
            el.textContent = text;
            if (itemStyle.color) el.style.color = itemStyle.color;
            if (itemStyle.fontSize) el.style.fontSize = itemStyle.fontSize;
            if (itemStyle.fontFamily) el.style.fontFamily = itemStyle.fontFamily;

            var diamond = document.createElement("i");
            diamond.className = "ticker-diamond";
            el.insertBefore(diamond, el.firstChild);
            track.appendChild(el);
        });

        // Duplicar el bloque para un bucle continuo sin saltos.
        var original = track.innerHTML;
        track.innerHTML = original + original;

        var mask = track.parentNode;
        if (mask && track.scrollWidth < mask.clientWidth * 1.5) {
            track.innerHTML = original + original + original + original;
        }

        var speed = Number((design && design.ticker_speed) || 34);
        var duration = Math.max(22, Math.min(60, speed));
        track.style.setProperty("--ticker-duration", duration + "s");
        track.style.animation = "none";
        void track.offsetWidth;
        track.style.animation = "";

        var bcv = $("bcv-value");
        if (bcv) {
            bcv.textContent = data.bcv_rate ? "Bs. " + formatNumber(data.bcv_rate, 2) : "Bs. —";
        }

        buildSocialPills(bottom, data, design);
    }

    function buildSocialPills(bottom, data, design) {
        var container = $("social-pill");
        if (!container) return;
        container.innerHTML = "";
        if (!design || design.show_social_in_ticker !== false) {
            container.classList.add("hidden");
            return;
        }
        container.classList.remove("hidden");

        var whatsapp = bottom.whatsapp_active === false ? "" : (bottom.whatsapp || data.whatsapp);
        var instagram = bottom.instagram_active === false ? "" : (bottom.instagram || data.instagram);
        var facebook = bottom.facebook_active === false ? "" : (bottom.facebook || data.facebook);
        var tiktok = bottom.tiktok_active === false ? "" : (bottom.tiktok || data.tiktok);

        if (whatsapp) {
            var wa = document.createElement("span");
            wa.className = "social-item whatsapp";
            wa.innerHTML = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M17.472 14.382c-.297-.149-1.758-.867-2.03-.967-.273-.099-.471-.148-.67.15-.197.297-.767.966-.94 1.164-.173.199-.347.223-.644.075-.297-.15-1.255-.463-2.39-1.475-.883-.788-1.48-1.761-1.653-2.059-.173-.297-.018-.458.13-.606.134-.133.298-.347.446-.52.149-.174.198-.298.298-.497.099-.198.05-.371-.025-.52-.075-.149-.669-1.612-.916-2.207-.242-.579-.487-.5-.669-.51-.173-.008-.371-.01-.57-.01-.198 0-.52.074-.792.372-.272.297-1.04 1.016-1.04 2.479 0 1.462 1.065 2.875 1.213 3.074.149.198 2.096 3.2 5.077 4.487.709.306 1.262.489 1.694.625.712.227 1.36.195 1.871.118.571-.085 1.758-.719 2.006-1.413.248-.694.248-1.289.173-1.413-.074-.124-.272-.198-.57-.347m-5.421 7.403h-.004a9.87 9.87 0 01-5.031-1.378l-.361-.214-3.741.982.998-3.648-.235-.374a9.86 9.86 0 01-1.51-5.26c.001-5.45 4.436-9.884 9.888-9.884 2.64 0 5.122 1.03 6.988 2.898a9.825 9.825 0 012.893 6.994c-.003 5.45-4.437 9.884-9.885 9.884m8.413-18.297A11.815 11.815 0 0012.05 0C5.495 0 .16 5.335.157 11.892c0 2.096.547 4.142 1.588 5.945L.057 24l6.305-1.654a11.882 11.882 0 005.683 1.448h.005c6.554 0 11.89-5.335 11.893-11.893a11.821 11.821 0 00-3.48-8.413Z"/></svg>';
            var waText = document.createElement("span");
            waText.textContent = whatsapp;
            wa.appendChild(waText);
            container.appendChild(wa);
        }

        if (instagram) {
            var ig = document.createElement("span");
            ig.className = "social-item instagram";
            ig.innerHTML = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 2.163c3.204 0 3.584.012 4.85.07 3.252.148 4.771 1.691 4.919 4.919.058 1.265.069 1.645.069 4.849 0 3.205-.012 3.584-.069 4.849-.149 3.225-1.664 4.771-4.919 4.919-1.266.058-1.644.07-4.85.07-3.204 0-3.584-.012-4.849-.07-3.26-.149-4.771-1.699-4.919-4.92-.058-1.265-.07-1.644-.07-4.849 0-3.204.013-3.583.07-4.849.149-3.227 1.664-4.771 4.919-4.919 1.266-.057 1.645-.069 4.849-.069zM12 0C8.741 0 8.333.014 7.053.072 2.695.272.273 2.69.073 7.052.014 8.333 0 8.741 0 12c0 3.259.014 3.668.072 4.948.2 4.358 2.618 6.78 6.98 6.98C8.333 23.986 8.741 24 12 24c3.259 0 3.668-.014 4.948-.072 4.354-.2 6.782-2.618 6.979-6.98.059-1.28.073-1.689.073-4.948 0-3.259-.014-3.667-.072-4.947-.196-4.354-2.617-6.78-6.979-6.98C15.668.014 15.259 0 12 0zm0 5.838a6.162 6.162 0 100 12.324 6.162 6.162 0 000-12.324zM12 16a4 4 0 110-8 4 4 0 010 8zm6.406-11.845a1.44 1.44 0 100 2.881 1.44 1.44 0 000-2.881z"/></svg>';
            var igText = document.createElement("span");
            igText.textContent = "@" + String(instagram).replace(/^@/, "");
            ig.appendChild(igText);
            container.appendChild(ig);
        }

        if (facebook) {
            var fb = document.createElement("span");
            fb.className = "social-item facebook";
            fb.innerHTML = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M22.675 0h-21.35C.597 0 0 .597 0 1.326v21.348C0 23.403.597 24 1.326 24H12.82v-9.294H9.692v-3.622h3.128V8.413c0-3.1 1.893-4.788 4.659-4.788 1.325 0 2.463.099 2.795.143v3.24l-1.918.001c-1.504 0-1.795.715-1.795 1.763v2.313h3.587l-.467 3.622h-3.12V24h6.116c.73 0 1.323-.597 1.323-1.326V1.326C24 .597 23.403 0 22.675 0z"/></svg>';
            var fbText = document.createElement("span");
            fbText.textContent = String(facebook).replace(/^https?:\/\/(www\.)?facebook\.com\//i, "");
            fb.appendChild(fbText);
            container.appendChild(fb);
        }

        if (tiktok) {
            var tt = document.createElement("span");
            tt.className = "social-item tiktok";
            tt.innerHTML = '<svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M19.59 6.69a4.83 4.83 0 01-3.77-4.25V2h-3.45v13.67a2.89 2.89 0 01-5.2 1.74 2.89 2.89 0 012.31-4.64 2.93 2.93 0 01.88.13V9.4a6.84 6.84 0 00-1-.05A6.33 6.33 0 005 20.1a6.34 6.34 0 0010.86-4.43v-7a8.16 8.16 0 004.77 1.52v-3.4a4.85 4.85 0 01-1-.1z"/></svg>';
            var ttText = document.createElement("span");
            ttText.textContent = "@" + String(tiktok).replace(/^@/, "");
            tt.appendChild(ttText);
            container.appendChild(tt);
        }
    }

    /* ---------------------------------------------------------------------
       Videos
       --------------------------------------------------------------------- */

    function normalizeVideoItem(value, scheduled) {
        var url = value;
        var title = "";
        var duration = 0;
        var intervalSeconds = 0;
        var blockGroup = "individual";
        var displayMode = "replace";
        var overlayFullscreen = true;
        if (value && typeof value === "object") {
            if (value.is_active === false) return null;
            url = value.url || value.src || value.value || "";
            title = value.title || value.name || "";
            duration = Number(value.duration || value.duration_seconds || 0) || 0;
            blockGroup = value.block_group || "individual";
            displayMode = value.display_mode || "replace";
            overlayFullscreen = value.overlay_fullscreen !== false;
            if (value.interval_seconds) {
                intervalSeconds = Number(value.interval_seconds) || 0;
            } else if (value.interval_minutes) {
                intervalSeconds = (Number(value.interval_minutes) || 0) * 60;
            }
        }
        if (!url) return null;
        var raw = String(url).trim();
        var youtubeId = extractYoutubeId(raw);
        if (youtubeId) {
            return {
                raw: raw,
                url: raw,
                kind: "youtube",
                id: youtubeId,
                title: title,
                duration: duration,
                intervalSeconds: intervalSeconds,
                blockGroup: blockGroup,
                displayMode: displayMode,
                overlayFullscreen: overlayFullscreen,
                scheduled: !!scheduled
            };
        }
        var driveId = extractDriveId(raw);
        if (driveId) {
            return {
                raw: raw,
                url: API_URL + "/media/drive/" + driveId,
                fallbackUrl: "https://drive.google.com/file/d/" + driveId + "/preview?autoplay=1",
                kind: "direct",
                id: driveId,
                title: title || "Promocional",
                duration: duration,
                intervalSeconds: intervalSeconds,
                blockGroup: blockGroup,
                displayMode: displayMode,
                overlayFullscreen: overlayFullscreen,
                scheduled: !!scheduled
            };
        }
        return {
            raw: raw,
            url: raw,
            kind: "direct",
            id: null,
            title: title,
            duration: duration,
            intervalSeconds: intervalSeconds,
            scheduled: !!scheduled
        };
    }

    function fallbackPlaylist(keywords) {
        var text = String(keywords || "").toLowerCase();
        if (text.indexOf("food") !== -1 || text.indexOf("restaurant") !== -1 || text.indexOf("comida") !== -1) {
            return ["https://www.youtube.com/watch?v=aqz-KE-bpKQ"];
        }
        if (text.indexOf("coffee") !== -1 || text.indexOf("cafe") !== -1 || text.indexOf("jazz") !== -1) {
            return ["https://www.youtube.com/watch?v=LXb3EKWsInQ"];
        }
        return [
            "https://www.youtube.com/watch?v=LXb3EKWsInQ",
            "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
            "https://www.youtube.com/watch?v=eRsGyueVLvQ"
        ];
    }

    function buildQueue(playlist, scheduled, data) {
        state.lastPlaylist = Array.isArray(playlist) ? playlist : [];
        state.lastScheduled = Array.isArray(scheduled) ? scheduled : [];

        // Mientras hay un video elegido desde el control remoto no se toca la cola.
        if (state.manualOverride) {
            return;
        }

        var queue = [];

        var scheduledRaw = [];
        state.lastScheduled.forEach(function (entry) {
            var item = normalizeVideoItem(entry, true);
            if (item) scheduledRaw.push(item);
        });

        if (data && data.video_source === "drive" && data.google_drive_link) {
            var primaryDrive = normalizeVideoItem(data.google_drive_link, false);
            if (primaryDrive) queue.push(primaryDrive);
        } else {
            state.lastPlaylist.forEach(function (entry) {
                var item = normalizeVideoItem(entry, false);
                if (item) queue.push(item);
            });
            if (!queue.length && data && data.google_drive_link && data.video_source !== "youtube") {
                var driveItem = normalizeVideoItem(data.google_drive_link, false);
                if (driveItem) queue.push(driveItem);
            }
        }

        if (!queue.length && scheduledRaw.length) {
            scheduledRaw.forEach(function (item) { queue.push(item); });
        }

        var signature = JSON.stringify({
            q: queue.map(function (item) { return item.kind + ":" + (item.id || item.url); }),
            s: scheduledRaw.map(function (item) { return item.kind + ":" + (item.id || item.url) + ":" + (item.duration || 0) + ":" + (item.intervalSeconds || 0) + ":" + (item.blockGroup || "individual") + ":" + (item.displayMode || "replace"); }),
            m: (data && data.scheduled_play_mode) || "sequential"
        });

        if (signature === state.queueSignature) {
            setupAdFrequency(data);
            if (!state.scheduledTimer && !state.inScheduled && state.scheduledQueue.length) {
                scheduleNextScheduledBreak();
            }
            return;
        }

        var scheduledItems = scheduledRaw.slice();
        if (data && data.scheduled_play_mode === "random" && scheduledItems.length > 1) {
            for (var s = scheduledItems.length - 1; s > 0; s--) {
                var r = Math.floor(Math.random() * (s + 1));
                var tmp = scheduledItems[s];
                scheduledItems[s] = scheduledItems[r];
                scheduledItems[r] = tmp;
            }
        }
        state.scheduledQueue = scheduledItems;

        state.queue = queue;
        state.queueSignature = signature;
        state.videoIndex = 0;
        state.scheduledIndex = 0;
        state.inScheduled = false;
        state.failedVideos = {};
        playCurrent();
        setupAdFrequency(data);
        scheduleNextScheduledBreak();
    }

    function playCurrent() {
        if (!state.queue.length) {
            showFallback();
            return;
        }
        var item = state.queue[state.videoIndex % state.queue.length];
        if (!item) {
            showFallback();
            return;
        }

        console.log("VScreenS play:", state.videoIndex, item.kind, item.id || item.url, item.scheduled ? "PROGRAMADO" : "");

        if (state.failedVideos[item.kind + ":" + (item.id || item.url)]) {
            nextVideo();
            return;
        }

        if (state.driveTimer) {
            window.clearTimeout(state.driveTimer);
            state.driveTimer = null;
        }
        if (state.preloadTimer) {
            window.clearTimeout(state.preloadTimer);
            state.preloadTimer = null;
        }

        state.currentItem = item;
        state.currentKind = item.kind;
        if (item.scheduled) {
            state.scheduledLastPlayed[item.kind + ":" + (item.id || item.url)] = Date.now();
        }
        updateVideoBadge(item);

        if (item.kind === "youtube") {
            playYoutube(item);
        } else if (item.kind === "drive_preview") {
            playDrivePreview(item);
        } else {
            playDirect(item);
        }
    }

    function runVideoTransition(mode, onMidpoint) {
        var resolved = mode || "fade";
        if (resolved === "none") {
            if (onMidpoint) onMidpoint();
            return;
        }
        var effects = ["fade", "zoom", "slide_left", "blur"];
        if (resolved === "random") {
            resolved = effects[Math.floor(Math.random() * effects.length)];
        } else if (effects.indexOf(resolved) === -1) {
            resolved = "fade";
        }
        var veil = $("video-transition-veil");
        if (!veil) {
            if (onMidpoint) onMidpoint();
            return;
        }
        if (state.transitionMidTimer) {
            window.clearTimeout(state.transitionMidTimer);
            state.transitionMidTimer = null;
        }
        if (state.transitionEndTimer) {
            window.clearTimeout(state.transitionEndTimer);
            state.transitionEndTimer = null;
        }
        veil.className = "video-transition-veil";
        void veil.offsetWidth;
        veil.className = "video-transition-veil is-active tx-" + resolved;
        state.transitionMidTimer = window.setTimeout(function () {
            state.transitionMidTimer = null;
            if (onMidpoint) onMidpoint();
        }, 220);
        state.transitionEndTimer = window.setTimeout(function () {
            state.transitionEndTimer = null;
            veil.className = "video-transition-veil";
        }, 580);
    }

    function nextVideo() {
        state.cuedId = null;
        if (state.cueTimer) {
            window.clearInterval(state.cueTimer);
            state.cueTimer = null;
        }
        if (state.driveTimer) {
            window.clearTimeout(state.driveTimer);
            state.driveTimer = null;
        }
        if (state.preloadTimer) {
            window.clearTimeout(state.preloadTimer);
            state.preloadTimer = null;
        }
        if (!state.queue.length) {
            showFallback();
            return;
        }
        var txMode = (state.config && state.config.design_settings && state.config.design_settings.playlist_transition) || "fade";
        var attempts = 0;
        do {
            state.videoIndex = (state.videoIndex + 1) % state.queue.length;
            attempts += 1;
            var candidate = state.queue[state.videoIndex];
            if (!candidate) break;
            var candKey = candidate.kind + ":" + (candidate.id || candidate.url);
            if (state.failedVideos[candKey]) continue;
            if (candidate.scheduled && candidate.intervalSeconds > 0 && state.queue.length > 1) {
                var lastTs = state.scheduledLastPlayed[candKey] || 0;
                if (lastTs && (Date.now() - lastTs) < candidate.intervalSeconds * 1000) {
                    continue;
                }
            }
            runVideoTransition(txMode, function () {
                playCurrent();
            });
            return;
        } while (attempts < state.queue.length);

        // Si todos fueron omitidos por intervalo, reproducir el siguiente no fallido.
        for (var k = 0; k < state.queue.length; k++) {
            var fallbackCand = state.queue[(state.videoIndex + k) % state.queue.length];
            if (fallbackCand && !state.failedVideos[fallbackCand.kind + ":" + (fallbackCand.id || fallbackCand.url)]) {
                state.videoIndex = (state.videoIndex + k) % state.queue.length;
                runVideoTransition(txMode, function () {
                    playCurrent();
                });
                return;
            }
        }

        showFallback();
        if (!state.failedRetryTimer && state.queue.length) {
            state.failedRetryTimer = window.setTimeout(function () {
                state.failedRetryTimer = null;
                state.failedVideos = {};
                playCurrent();
            }, 45000);
        }
    }

    /* --- YouTube --------------------------------------------------------- */

    function loadYouTubeApi(callback) {
        if (window.YT && window.YT.Player) {
            callback();
            return;
        }

        var existing = document.getElementById("youtube-iframe-api");
        if (!existing) {
            var tag = document.createElement("script");
            tag.id = "youtube-iframe-api";
            tag.src = "https://www.youtube.com/iframe_api";
            document.head.appendChild(tag);
        }

        if (!window.__vsYtCallbacks) window.__vsYtCallbacks = [];
        window.__vsYtCallbacks.push(callback);

        window.onYouTubeIframeAPIReady = function () {
            var callbacks = window.__vsYtCallbacks || [];
            window.__vsYtCallbacks = [];
            callbacks.forEach(function (fn) {
                try {
                    fn();
                } catch (err) {
                    console.warn("YT callback error", err);
                }
            });
        };
    }

    function ensurePlayer(callback) {
        if (state.playerReady && state.player) {
            callback();
            return;
        }

        loadYouTubeApi(function () {
            if (state.playerReady && state.player) {
                callback();
                return;
            }
            if (state.playerLoading) {
                window.setTimeout(function () {
                    ensurePlayer(callback);
                }, 300);
                return;
            }
            state.playerLoading = true;
            var initialId = (state.currentItem && state.currentItem.kind === "youtube") ? state.currentItem.id : undefined;
            state.playerInitialId = initialId || null;

            state.player = new window.YT.Player("yt-player", {
                width: "100%",
                height: "100%",
                videoId: initialId,
                playerVars: {
                    autoplay: 1,
                    controls: (state.config && state.config.allow_youtube_control) ? 1 : 0,
                    disablekb: (state.config && state.config.allow_youtube_control) ? 0 : 1,
                    enablejsapi: 1,
                    fs: 0,
                    iv_load_policy: 3,
                    modestbranding: 1,
                    playsinline: 1,
                    rel: (state.config && state.config.allow_youtube_control) ? 1 : 0,
                    origin: window.location.origin
                },
                events: {
                    onReady: function (event) {
                        state.playerReady = true;
                        state.playerLoading = false;
                        state.playerFresh = true;
                        try {
                            event.target.setVolume(getYoutubeTargetVolume());
                            if (state.muted) {
                                event.target.mute();
                            } else {
                                event.target.unMute();
                            }
                            event.target.playVideo();
                            window.setTimeout(function () {
                                try {
                                    if (!state.muted && event.target.getPlayerState && event.target.getPlayerState() !== 1) {
                                        event.target.mute();
                                        event.target.playVideo();
                                        state.muted = true;
                                        syncSoundButtonUI();
                                        showSoundToggle();
                                    }
                                } catch (e) { }
                            }, 1400);
                        } catch (err) {
                            console.warn("YT ready play error", err);
                        }
                        syncSoundButtonUI();
                        callback();
                    },
                    onStateChange: function (event) {
                        if (event.data === window.YT.PlayerState.PLAYING) {
                            hideFallback();
                            showSoundToggle();
                        }
                        if (event.data === window.YT.PlayerState.ENDED) {
                            if (state.inPriority) {
                                finishPriority();
                            } else if (state.inScheduled) {
                                finishScheduledBreak();
                            } else if (state.manualOverride) {
                                playRelatedNext();
                            } else if (playCuedNext()) {
                                // El siguiente video ya está cargado: arranca al instante.
                            } else {
                                nextVideo();
                            }
                        }
                    },
                    onError: function (event) {
                        var errCode = event && event.data;
                        console.warn("YouTube error", errCode);
                        var errReason = "Error de YouTube (" + (errCode || "desconocido") + ")";
                        if (errCode === 101 || errCode === 150) {
                            errReason = "El propietario bloqueó la reproducción externa (Error " + errCode + ")";
                        } else if (errCode === 100) {
                            errReason = "Video no disponible o privado";
                        } else if (errCode === 2) {
                            errReason = "ID de video inválido";
                        } else if (errCode === 5) {
                            errReason = "Error de reproductor HTML5";
                        }
                        if (state.currentItem) {
                            reportVideoFailure(state.currentItem, "YT_" + (errCode || "ERR"), errReason);
                        }
                        if (state.inPriority) {
                            finishPriority();
                            return;
                        }
                        if (state.inScheduled) {
                            finishScheduledBreak();
                            return;
                        }
                        if (state.manualOverride) {
                            playRelatedNext();
                            return;
                        }
                        window.setTimeout(nextVideo, 700);
                    }
                }
            });
        });
    }

    function scheduleNextCue() {
        // Desactivado intencionalmente: llamar cueVideoById() sobre el mismo player activo
        // de YouTube detiene el video actual y congela la pantalla en estado CUED.
        if (state.cueTimer) {
            window.clearInterval(state.cueTimer);
            state.cueTimer = null;
        }
        state.cuedId = null;
    }

    function playCuedNext() {
        if (!state.cuedId || state.queue.length < 2 || !state.playerReady || !state.player) {
            return false;
        }
        var next = state.queue[(state.videoIndex + 1) % state.queue.length];
        if (!next || next.id !== state.cuedId) {
            return false;
        }
        state.videoIndex = (state.videoIndex + 1) % state.queue.length;
        state.currentItem = next;
        state.cuedId = null;
        updateVideoBadge(next);
        try {
            state.player.playVideo();
            return true;
        } catch (err) {
            return false;
        }
    }

    function playYoutube(item) {
        ensurePlayer(function () {
            if (!item.id) {
                nextVideo();
                return;
            }

            var start = function () {
                var filePlayer = $("file-player");
                if (filePlayer) {
                    filePlayer.pause();
                    filePlayer.classList.add("hidden");
                }
                var driveFrame = $("drive-frame");
                if (driveFrame) {
                    driveFrame.src = "about:blank";
                    driveFrame.classList.add("hidden");
                }
                var yt = $("yt-player");
                if (yt) yt.classList.remove("hidden");

                // Si el reproductor nació con este mismo video, no hace falta
                // volver a cargarlo: basta con reproducirlo.
                if (state.playerFresh && state.playerInitialId && item.id === state.playerInitialId) {
                    state.playerFresh = false;
                    try {
                        state.player.playVideo();
                        hideFallback();
                        showSoundToggle();
                        scheduleNextPreload();
                        window.setTimeout(function () {
                            try {
                                if (state.player && state.player.getPlayerState) {
                                    var st = state.player.getPlayerState();
                                    if (st !== 1 && st !== 3) {
                                        state.player.mute();
                                        state.player.playVideo();
                                        state.muted = true;
                                        syncSoundButtonUI();
                                        showSoundToggle();
                                    }
                                }
                            } catch (e) {}
                        }, 2500);
                    } catch (err) {
                        console.warn("YouTube initial play error", err);
                    }
                    return;
                }

                try {
                    state.player.loadVideoById({ videoId: item.id });
                    state.player.playVideo();
                    hideFallback();
                    showSoundToggle();
                    scheduleNextCue();
                    scheduleNextPreload();
                } catch (err) {
                    console.warn("YouTube load error", err);
                    nextVideo();
                }
            };

            // El primer loadVideoById justo después de onReady falla en algunos
            // navegadores de TV. Se le da un instante al reproductor para
            // terminar de inicializarse.
            if (state.playerFresh) {
                state.playerFresh = false;
                window.setTimeout(start, 800);
            } else {
                start();
            }
        });
    }

    function playDrivePreview(item) {
        var filePlayer = $("file-player");
        var yt = $("yt-player");
        if (yt) yt.classList.add("hidden");
        if (state.playerReady && state.player && state.player.pauseVideo) {
            try { state.player.pauseVideo(); } catch (e) {}
        }
        var driveFrame = $("drive-frame");
        var directUrl = item.id ? ("https://drive.google.com/uc?export=download&id=" + item.id) : item.url;

        var startIframeFallback = function () {
            if (filePlayer) {
                filePlayer.pause();
                filePlayer.classList.add("hidden");
            }
            if (!driveFrame) {
                if (state.inScheduled) finishScheduledBreak();
                else nextVideo();
                return;
            }
            driveFrame.classList.remove("hidden");
            driveFrame.src = item.url;
            hideFallback();
            syncSoundButtonUI();
            showSoundToggle();
            scheduleNextPreload();
        };

        var finishCurrentDrive = function () {
            if (state.inPriority) {
                finishPriority();
            } else if (state.inScheduled) {
                finishScheduledBreak();
            } else {
                nextVideo();
            }
        };

        var pauseSec = state.config && Number(state.config.pause_duration) > 15
            ? Number(state.config.pause_duration)
            : 45;
        var durationSec = item.duration && item.duration > 5 ? item.duration : pauseSec;

        if (filePlayer && item.id) {
            if (driveFrame) {
                driveFrame.src = "about:blank";
                driveFrame.classList.add("hidden");
            }
            var fellBack = false;
            var fallbackTimer = window.setTimeout(function () {
                if (!fellBack && filePlayer.readyState < 2) {
                    fellBack = true;
                    startIframeFallback();
                }
            }, 4500);

            filePlayer.classList.remove("hidden");
            filePlayer.muted = state.muted;
            filePlayer.volume = 1;
            filePlayer.loop = state.queue.length === 1 && !state.inScheduled;
            filePlayer.src = directUrl;
            filePlayer.oncanplay = function () {
                window.clearTimeout(fallbackTimer);
            };
            filePlayer.onerror = function () {
                window.clearTimeout(fallbackTimer);
                if (!fellBack) {
                    fellBack = true;
                    startIframeFallback();
                }
            };
            filePlayer.onended = function () {
                window.clearTimeout(fallbackTimer);
                finishCurrentDrive();
            };
            var p = filePlayer.play();
            if (p && p.catch) {
                p.catch(function () {
                    if (!state.muted) {
                        state.muted = true;
                        filePlayer.muted = true;
                        syncSoundButtonUI();
                        showSoundToggle();
                        filePlayer.play().catch(function () {
                            if (!fellBack) {
                                fellBack = true;
                                startIframeFallback();
                            }
                        });
                    }
                });
            }
            hideFallback();
            syncSoundButtonUI();
            showSoundToggle();
            scheduleNextPreload();
        } else {
            startIframeFallback();
        }

        if (state.queue.length > 1 || state.inScheduled) {
            state.driveTimer = window.setTimeout(finishCurrentDrive, durationSec * 1000);
        }
    }

    function scheduleNextPreload() {
        if (state.preloadTimer) {
            window.clearTimeout(state.preloadTimer);
            state.preloadTimer = null;
        }
        var targetToPreload = null;
        if (state.scheduledQueue && state.scheduledQueue.length && !state.inScheduled) {
            var nextSched = state.scheduledQueue[state.scheduledIndex % state.scheduledQueue.length];
            if (nextSched && nextSched.kind === "direct") {
                targetToPreload = nextSched;
            }
        }
        if (!targetToPreload && state.queue && state.queue.length >= 2) {
            targetToPreload = state.queue[(state.videoIndex + 1) % state.queue.length];
        }
        if (!targetToPreload) return;

        var triggerPreload = function () {
            if (targetToPreload.kind === "direct") {
                var preloader = $("file-preloader");
                if (preloader && preloader.getAttribute("data-src") !== targetToPreload.url) {
                    preloader.onerror = function () {
                        state.failedVideos[targetToPreload.kind + ":" + (targetToPreload.id || targetToPreload.url)] = true;
                        console.warn("VScreenS preload error (background):", targetToPreload.url);
                    };
                    preloader.setAttribute("data-src", targetToPreload.url);
                    preloader.src = targetToPreload.url;
                    preloader.preload = "auto";
                    try { preloader.load(); } catch (e) {}
                }
            } else if (targetToPreload.kind === "youtube" && targetToPreload.id) {
                var img = new Image();
                img.src = "https://i.ytimg.com/vi/" + targetToPreload.id + "/hqdefault.jpg";
            }
        };

        var filePlayer = $("file-player");
        if (state.currentKind === "direct" && filePlayer && isFinite(filePlayer.duration) && filePlayer.duration > 25) {
            var delayMs = Math.max(1000, (filePlayer.duration - 20) * 1000);
            state.preloadTimer = window.setTimeout(triggerPreload, delayMs);
        } else if (state.currentKind === "youtube" && state.playerReady && state.player && state.player.getDuration) {
            var ytDur = 0;
            try { ytDur = Number(state.player.getDuration() || 0); } catch (e) {}
            var ytDelay = ytDur > 35 ? Math.max(4000, (ytDur - 30) * 1000) : 5000;
            state.preloadTimer = window.setTimeout(triggerPreload, ytDelay);
        } else {
            state.preloadTimer = window.setTimeout(triggerPreload, 5000);
        }
    }

    function playDirect(item) {
        var filePlayer = $("file-player");
        var yt = $("yt-player");
        if (yt) yt.classList.add("hidden");
        if (state.playerReady && state.player && state.player.pauseVideo) {
            try { state.player.pauseVideo(); } catch (e) {}
        }
        var driveFrame = $("drive-frame");
        if (driveFrame) {
            driveFrame.src = "about:blank";
            driveFrame.classList.add("hidden");
        }
        if (!filePlayer) return;

        // Liberar preloader antes de reproducir para no saturar decodificadores de hardware en TV
        var preloader = $("file-preloader");
        if (preloader) {
            try {
                preloader.pause();
                preloader.removeAttribute("src");
                preloader.removeAttribute("data-src");
                preloader.load();
            } catch (e) {}
        }

        // Reiniciar ganancia AGC al empezar un nuevo video para evitar picos heredados del video anterior
        if (state.audioPipeline && state.audioPipeline.agcGain) {
            state.audioPipeline.currentAgc = 0.45;
            try {
                state.audioPipeline.agcGain.gain.setValueAtTime(0.45, state.audioPipeline.ctx.currentTime);
            } catch (e) {}
        }

        filePlayer.classList.remove("hidden");
        filePlayer.muted = state.muted;
        filePlayer.volume = 1;
        filePlayer.loop = state.queue.length === 1 && !state.inScheduled && !state.inPriority;
        filePlayer.src = item.url;
        var directReady = false;
        var handleDirectFail = function (reason) {
            if (item && item.url && item.url.indexOf("/media/drive/") !== -1 && !item._driveIframeTried) {
                var m = item.url.match(/\/media\/drive\/([A-Za-z0-9_-]+)/);
                if (m && m[1]) {
                    var fallbackItem = {
                        kind: "drive_preview",
                        id: m[1],
                        url: "https://drive.google.com/file/d/" + m[1] + "/preview",
                        title: item.title,
                        scheduled: item.scheduled,
                        intervalSeconds: item.intervalSeconds,
                        _driveIframeTried: true
                    };
                    playDrivePreview(fallbackItem);
                    return;
                }
            }
            reportVideoFailure(item, "DIRECT_ERR", reason);
            if (state.inPriority) finishPriority();
            else if (state.inScheduled) finishScheduledBreak();
            else nextVideo();
        };
        var directFailTimer = window.setTimeout(function () {
            if (!directReady) {
                handleDirectFail("Tiempo de espera agotado al cargar video");
            }
        }, 12000);
        filePlayer.oncanplay = function () {
            directReady = true;
            window.clearTimeout(directFailTimer);
        };
        filePlayer.onplaying = function () {
            directReady = true;
            window.clearTimeout(directFailTimer);
        };
        filePlayer.onerror = function () {
            window.clearTimeout(directFailTimer);
            handleDirectFail("Formato no compatible o enlace inaccesible");
        };
        filePlayer.onended = function () {
            window.clearTimeout(directFailTimer);
            if (state.inPriority) {
                finishPriority();
            } else if (state.inScheduled) {
                finishScheduledBreak();
            } else {
                nextVideo();
            }
        };
        var promise = filePlayer.play();
        if (promise && promise.catch) {
            promise.catch(function () {
                if (!state.muted) {
                    state.muted = true;
                    filePlayer.muted = true;
                    syncSoundButtonUI();
                    showSoundToggle();
                    filePlayer.play().catch(function () {
                        showFallback();
                    });
                } else {
                    showFallback();
                }
            });
        }
        syncSoundButtonUI();
        showSoundToggle();
        hideFallback();
        filePlayer.onloadedmetadata = function () {
            try {
                var vw = filePlayer.videoWidth || 0;
                var vh = filePlayer.videoHeight || 0;
                var cw = filePlayer.clientWidth || 16;
                var ch = filePlayer.clientHeight || 9;
                if (vw > 0 && vh > 0 && cw > 0 && ch > 0) {
                    var vRatio = vw / vh;
                    var cRatio = cw / ch;
                    filePlayer.style.objectFit = Math.abs(vRatio - cRatio) < 0.14 ? "cover" : "contain";
                } else {
                    filePlayer.style.objectFit = "contain";
                }
            } catch (e) {
                filePlayer.style.objectFit = "contain";
            }
            scheduleNextPreload();
        };
        boostDirectAudio(filePlayer);
        scheduleNextPreload();
    }

    function showVideoToast(text, kind, durationMs) {
        var el = $("video-toast");
        if (!el || !text) return;
        el.textContent = text;
        el.className = "video-toast" + (kind === "info" ? " is-info" : "");
        if (state.toastTimer) {
            window.clearTimeout(state.toastTimer);
        }
        state.toastTimer = window.setTimeout(function () {
            el.classList.add("hidden");
            state.toastTimer = null;
        }, durationMs || 4500);
    }

    function reportVideoFailure(item, reasonCode, reasonText) {
        if (!item) return;
        var key = item.kind + ":" + (item.id || item.url);
        state.failedVideos[key] = true;
        console.warn("VScreenS video error:", item.title || item.url, reasonCode, reasonText);
        if (!previewCompanyId && state.uuid && !state.reportedErrors[key]) {
            state.reportedErrors[key] = true;
            fetch(API_URL + "/devices/" + encodeURIComponent(state.uuid) + "/video-error", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    title: item.title || "Video",
                    url: item.url || "",
                    reason: reasonCode + " - " + reasonText
                })
            }).catch(function () {});
        }
    }

    function getYoutubeTargetVolume() {
        var preamp = Number(state.audioPreamp);
        if (!isFinite(preamp)) preamp = 100;
        preamp = Math.max(0, Math.min(200, preamp));
        if (state.audioAutoEq) {
            return Math.min(100, Math.max(0, Math.round(preamp * 0.85)));
        }
        return Math.min(100, Math.max(0, Math.round(preamp)));
    }

    function applyAudioSettings(design) {
        if (design) {
            if (typeof design.audio_auto_equalizer === "boolean") {
                state.audioAutoEq = design.audio_auto_equalizer;
            }
            if (design.audio_preamp !== undefined && design.audio_preamp !== null) {
                var p = Number(design.audio_preamp);
                if (isFinite(p)) state.audioPreamp = Math.max(0, Math.min(200, p));
            }
            if (design.audio_eq_low !== undefined && design.audio_eq_low !== null) {
                var bl = Number(design.audio_eq_low);
                if (isFinite(bl)) state.audioEqLow = Math.max(-12, Math.min(12, bl));
            }
            if (design.audio_eq_mid !== undefined && design.audio_eq_mid !== null) {
                var bm = Number(design.audio_eq_mid);
                if (isFinite(bm)) state.audioEqMid = Math.max(-12, Math.min(12, bm));
            }
            if (design.audio_eq_high !== undefined && design.audio_eq_high !== null) {
                var bh = Number(design.audio_eq_high);
                if (isFinite(bh)) state.audioEqHigh = Math.max(-12, Math.min(12, bh));
            }
        }
        var preampRatio = Math.max(0, Math.min(2.0, state.audioPreamp / 100));
        if (state.audioPipeline) {
            var pl = state.audioPipeline;
            var now = pl.ctx.currentTime;
            pl.preampGain.gain.setTargetAtTime(preampRatio, now, 0.08);
            pl.lowShelf.gain.setTargetAtTime(state.audioEqLow, now, 0.1);
            pl.midPresence.gain.setTargetAtTime(state.audioEqMid, now, 0.1);
            pl.highShelf.gain.setTargetAtTime(state.audioEqHigh, now, 0.1);
            if (state.audioAutoEq) {
                pl.comp.ratio.setTargetAtTime(4, now, 0.1);
            } else {
                pl.comp.ratio.setTargetAtTime(1, now, 0.1);
                pl.agcGain.gain.setTargetAtTime(1.0, now, 0.1);
            }
        }
        if (state.playerReady && state.player && state.player.setVolume) {
            try {
                state.player.setVolume(getYoutubeTargetVolume());
            } catch (e) {}
        }
    }

    function boostDirectAudio(videoEl) {
        if (!videoEl) return;
        if (videoEl.__vsAudioBoosted) {
            applyAudioSettings();
            return;
        }
        try {
            var AudioCtx = window.AudioContext || window.webkitAudioContext;
            if (!AudioCtx) return;
            var ctx = state.audioCtx || new AudioCtx();
            state.audioCtx = ctx;
            if (ctx.state === "suspended" && ctx.resume) {
                ctx.resume().catch(function () {});
            }
            var src = ctx.createMediaElementSource(videoEl);

            // EQ de 3 bandas configurable (común para Playlist y Programados)
            var lowShelf = ctx.createBiquadFilter();
            lowShelf.type = "lowshelf";
            lowShelf.frequency.value = 100;
            lowShelf.gain.value = state.audioEqLow || 0;

            var midPresence = ctx.createBiquadFilter();
            midPresence.type = "peaking";
            midPresence.frequency.value = 2400;
            midPresence.Q.value = 0.9;
            midPresence.gain.value = state.audioEqMid !== undefined ? state.audioEqMid : 2;

            var highShelf = ctx.createBiquadFilter();
            highShelf.type = "highshelf";
            highShelf.frequency.value = 8000;
            highShelf.gain.value = state.audioEqHigh !== undefined ? state.audioEqHigh : 1;

            // Compresor suave
            var comp = ctx.createDynamicsCompressor();
            comp.threshold.value = -26;
            comp.knee.value = 18;
            comp.ratio.value = state.audioAutoEq ? 6 : 1;
            comp.attack.value = 0.003;
            comp.release.value = 0.22;

            // Nivelador dinámico (AGC) + Analizador RMS
            var agcGain = ctx.createGain();
            agcGain.gain.value = 0.45;

            var analyser = ctx.createAnalyser();
            analyser.fftSize = 1024;
            var dataBuf = new Uint8Array(analyser.fftSize);

            // Limitador de seguridad para evitar saturación y picos altos
            var limiter = ctx.createDynamicsCompressor();
            limiter.threshold.value = -10.0;
            limiter.knee.value = 0;
            limiter.ratio.value = 20;
            limiter.attack.value = 0.001;
            limiter.release.value = 0.08;

            // Preamplificador general configurable (0%..200%)
            var preampGain = ctx.createGain();
            preampGain.gain.value = Math.max(0, Math.min(2.0, (state.audioPreamp || 100) / 100));

            src.connect(lowShelf);
            lowShelf.connect(midPresence);
            midPresence.connect(highShelf);
            highShelf.connect(comp);
            comp.connect(analyser);
            comp.connect(agcGain);
            agcGain.connect(limiter);
            limiter.connect(preampGain);
            preampGain.connect(ctx.destination);

            var pipeline = {
                ctx: ctx,
                src: src,
                lowShelf: lowShelf,
                midPresence: midPresence,
                highShelf: highShelf,
                comp: comp,
                agcGain: agcGain,
                limiter: limiter,
                preampGain: preampGain,
                analyser: analyser,
                dataBuf: dataBuf,
                currentAgc: 0.45
            };
            state.audioPipeline = pipeline;
            videoEl.__vsAudioBoosted = true;

            window.setInterval(function () {
                if (!state.audioAutoEq || videoEl.paused || videoEl.ended || state.muted) return;
                if (ctx.state === "suspended") return;
                analyser.getByteTimeDomainData(dataBuf);
                var sumSq = 0;
                for (var i = 0; i < dataBuf.length; i++) {
                    var norm = (dataBuf[i] - 128) / 128;
                    sumSq += norm * norm;
                }
                var rms = Math.sqrt(sumSq / dataBuf.length);
                if (rms < 0.006) return; // Ignorar silencios
                var targetRms = 0.065;
                var desired = Math.min(2.2, Math.max(0.10, targetRms / rms));
                var alpha = desired < pipeline.currentAgc ? 0.48 : 0.06;
                pipeline.currentAgc = pipeline.currentAgc + (desired - pipeline.currentAgc) * alpha;
                agcGain.gain.setTargetAtTime(pipeline.currentAgc, ctx.currentTime, 0.07);
            }, 90);
        } catch (e) {
            // Si el origen no soporta Web Audio CORS, se reproduce normalmente con volume=1
        }
    }

    function updateVideoBadge(item) {
        var badge = $("video-badge");
        if (!badge) return;
        var label = item.title || (item.scheduled ? "Contenido programado" : "VScreenS TV");
        badge.innerHTML = "";
        if (item.scheduled) {
            var strong = document.createElement("strong");
            strong.textContent = "PROGRAMADO · ";
            badge.appendChild(strong);
        }
        badge.appendChild(document.createTextNode(label));
        badge.classList.remove("hidden");
    }

    function showFallback() {
        var fallback = $("video-fallback");
        if (fallback) fallback.classList.remove("hidden");
        var badge = $("video-badge");
        if (badge) badge.classList.add("hidden");
        startFallbackRotation();
    }

    function hideFallback() {
        var fallback = $("video-fallback");
        if (fallback) fallback.classList.add("hidden");
        if (state.fallbackTimer) {
            window.clearInterval(state.fallbackTimer);
            state.fallbackTimer = null;
        }
    }

    function startFallbackRotation() {
        if (state.fallbackTimer) return;
        state.fallbackTimer = window.setInterval(function () {
            if (!state.sidebarSlides.length) return;
            state.fallbackIndex = (state.fallbackIndex + 1) % state.sidebarSlides.length;
            var slide = state.sidebarSlides[state.fallbackIndex];
            var title = $("fallback-title");
            var sub = $("fallback-sub");
            if (title && slide.title) title.textContent = slide.title;
            if (sub && (slide.sub || slide.price)) sub.textContent = slide.sub || slide.price;
        }, 6000);
    }

    function showSoundToggle() {
        var button = $("sound-toggle");
        if (!button) return;
        button.classList.add("is-visible");
        if (state.soundHideTimer) window.clearTimeout(state.soundHideTimer);
        if (!state.muted) {
            state.soundHideTimer = window.setTimeout(function () {
                if (!state.muted) button.classList.remove("is-visible");
            }, 12000);
        }
    }

    function syncSoundButtonUI() {
        var button = $("sound-toggle");
        if (!button) return;
        var label = button.querySelector(".sound-label");
        if (state.muted) {
            button.classList.remove("is-on");
            if (label) label.textContent = "Activar sonido";
        } else {
            button.classList.add("is-on");
            if (label) label.textContent = "Sonido activo";
        }
    }

    function toggleSound() {
        var filePlayer = $("file-player");
        try {
            if (state.muted) {
                if (state.player && state.playerReady) {
                    state.player.unMute();
                    state.player.setVolume(100);
                }
                if (filePlayer) filePlayer.muted = false;
                state.muted = false;
            } else {
                if (state.player && state.playerReady) {
                    state.player.mute();
                }
                if (filePlayer) filePlayer.muted = true;
                state.muted = true;
            }
        } catch (err) {
            console.warn("Sound toggle error", err);
        }
        syncSoundButtonUI();
        showSoundToggle();
    }

    /* --- Prioridad / anuncios ------------------------------------------- */

    function handlePriority(url) {
        if (!url) {
            if (state.priorityUrl) {
                state.priorityUrl = null;
                state.inPriority = false;
                hideOverlay("priority-overlay");
                resumeNormalVideo();
            }
            return;
        }
        if (url === state.priorityUrl && state.inPriority) return;
        state.priorityUrl = url;

        if (isYoutubeUrl(url)) {
            var id = extractYoutubeId(url);
            if (!id) return;
            state.priorityReturnItem = state.currentItem;
            state.inPriority = true;
            ensurePlayer(function () {
                state.player.loadVideoById({ videoId: id });
                state.player.playVideo();
            });
        } else {
            var overlay = $("priority-overlay");
            var video = $("priority-video");
            if (!overlay || !video) return;
            state.inPriority = true;
            video.muted = state.muted;
            video.src = driveToDirect(url);
            overlay.classList.remove("hidden");
            var cleanup = function () {
                overlay.classList.add("hidden");
                video.pause();
                state.inPriority = false;
                state.priorityUrl = null;
                resumeNormalVideo();
            };
            video.onended = cleanup;
            video.onerror = cleanup;
            var promise = video.play();
            if (promise && promise.catch) {
                promise.catch(function () {
                    video.muted = true;
                    var retry = video.play();
                    if (retry && retry.catch) retry.catch(cleanup);
                });
            }
        }
    }

    function finishPriority() {
        state.inPriority = false;
        state.priorityUrl = null;
        resumeNormalVideo();
    }

    function resumeNormalVideo() {
        state.videoIndex = 0;
        playCurrent();
    }

    function setupAdFrequency(data) {
        if (state.adTimer) {
            window.clearInterval(state.adTimer);
            state.adTimer = null;
        }
        var adUrl = data.priority_content_url || data.google_drive_link;
        if (!adUrl || !data.ad_frequency) return;
        var seconds = Number(data.ad_frequency);
        if (!isFinite(seconds) || seconds < 10) return;
        state.adTimer = window.setInterval(function () {
            if (state.inPriority || state.inScheduled) return;
            handlePriority(adUrl);
        }, seconds * 1000);
    }

    function scheduleNextScheduledBreak() {
        if (state.scheduledTimer) {
            window.clearTimeout(state.scheduledTimer);
            state.scheduledTimer = null;
        }
        if (!state.scheduledQueue || !state.scheduledQueue.length || !state.queue.length) return;
        if (state.currentItem && state.currentItem.scheduled) return;
        var nextSched = state.scheduledQueue[state.scheduledIndex % state.scheduledQueue.length];
        if (!nextSched) return;
        var waitSec = nextSched.intervalSeconds && nextSched.intervalSeconds > 0
            ? nextSched.intervalSeconds
            : Math.max(120, Number((state.config && state.config.pause_duration) || 5) * 60);
        state.scheduledTimer = window.setTimeout(function () {
            playScheduledBreak();
        }, waitSec * 1000);
    }

    function playScheduledBreak() {
        if (state.inPriority || state.inScheduled || state.manualOverride) {
            scheduleNextScheduledBreak();
            return;
        }
        if (!state.scheduledQueue || !state.scheduledQueue.length) return;

        var schedItem = state.scheduledQueue[state.scheduledIndex % state.scheduledQueue.length];
        state.scheduledIndex = (state.scheduledIndex + 1) % state.scheduledQueue.length;
        if (!schedItem) return;
        if (state.failedVideos[schedItem.kind + ":" + (schedItem.id || schedItem.url)]) {
            scheduleNextScheduledBreak();
            return;
        }

        // Si pertenece a un bloque agrupado, encolar los demás del mismo bloque para reproducirlos continuos
        state.scheduledBlockQueue = [];
        if (schedItem.blockGroup && schedItem.blockGroup !== "individual") {
            var schedKey0 = schedItem.kind + ":" + (schedItem.id || schedItem.url);
            state.scheduledQueue.forEach(function (candidate) {
                var cKey = candidate.kind + ":" + (candidate.id || candidate.url);
                if (cKey !== schedKey0 && candidate.blockGroup === schedItem.blockGroup && !state.failedVideos[cKey]) {
                    state.scheduledBlockQueue.push(candidate);
                }
            });
        }

        // Si es modo Superpuesto sin Audio: mostrar encima sin pausar el video ni cortar el audio
        if (schedItem.displayMode === "overlay") {
            playOverlayPromo(schedItem);
            return;
        }

        state.scheduledResumeIndex = state.videoIndex;
        state.scheduledResumePos = 0;
        if (state.currentKind === "youtube" && state.player && state.playerReady) {
            try {
                if (state.player.getCurrentTime) {
                    state.scheduledResumePos = Number(state.player.getCurrentTime() || 0);
                }
                state.player.pauseVideo();
            } catch (e) {}
        } else if (state.currentKind === "direct") {
            var fp = $("file-player");
            if (fp) {
                state.scheduledResumePos = Number(fp.currentTime || 0);
                fp.pause();
            }
        }

        state.inScheduled = true;
        var txMode = (state.config && state.config.design_settings && state.config.design_settings.scheduled_transition) || "random";
        runVideoTransition(txMode, function () {
            state.currentItem = schedItem;
            state.currentKind = schedItem.kind;
            updateVideoBadge(schedItem);

            if (schedItem.kind === "youtube") {
                playYoutube(schedItem);
            } else if (schedItem.kind === "drive_preview") {
                playDrivePreview(schedItem);
            } else {
                playDirect(schedItem);
            }
        });
    }

    function playOverlayPromo(schedItem) {
        var layer = $("promo-overlay-layer");
        var img = $("promo-overlay-img");
        var vid = $("promo-overlay-video");
        if (!layer || !img || !vid || !schedItem || !schedItem.url) {
            scheduleNextScheduledBreak();
            return;
        }

        if (state.overlayTimer) {
            window.clearTimeout(state.overlayTimer);
            state.overlayTimer = null;
        }

        var raw = String(schedItem.raw || schedItem.url || "").toLowerCase();
        var isImage = /\.(png|jpe?g|gif|webp|svg)(\?|$)/i.test(raw);
        var driveId = schedItem.id && schedItem.url.indexOf("/media/drive/") !== -1 ? schedItem.id : null;
        var mediaUrl = schedItem.url;
        var holdSec = Math.max(2, Number(schedItem.duration || 8));

        var tx = (state.config && state.config.design_settings && state.config.design_settings.overlay_transition) || "zoom";
        var txChoices = ["fade", "zoom", "slide_up", "slide_left", "blur"];
        if (tx === "random" || txChoices.indexOf(tx) === -1) {
            tx = txChoices[Math.floor(Math.random() * txChoices.length)];
        }

        var stageOnly = schedItem.overlayFullscreen === false;
        var hostTarget = stageOnly ? $("main-stage") : document.body;
        if (hostTarget && layer.parentNode !== hostTarget) {
            hostTarget.appendChild(layer);
        }
        layer.className = "promo-overlay-layer" + (stageOnly ? " is-stage-only" : "");
        img.classList.add("hidden");
        vid.classList.add("hidden");

        var startDisplay = function () {
            layer.classList.remove("hidden");
            void layer.offsetWidth;
            layer.classList.add("ov-in-" + tx);

            state.overlayTimer = window.setTimeout(function () {
                layer.classList.remove("ov-in-" + tx);
                layer.classList.add("ov-out-" + tx);
                state.overlayTimer = window.setTimeout(function () {
                    layer.className = "promo-overlay-layer hidden";
                    img.classList.add("hidden");
                    img.removeAttribute("src");
                    try {
                        vid.pause();
                        vid.classList.add("hidden");
                        vid.removeAttribute("src");
                        vid.load();
                    } catch (e) {}
                    if (state.scheduledBlockQueue && state.scheduledBlockQueue.length > 0) {
                        var nextOv = state.scheduledBlockQueue.shift();
                        if (nextOv && nextOv.displayMode === "overlay") {
                            playOverlayPromo(nextOv);
                            return;
                        }
                    }
                    scheduleNextScheduledBreak();
                }, 520);
            }, holdSec * 1000);
        };

        if (isImage) {
            img.onload = startDisplay;
            img.onerror = function () {
                reportVideoFailure(schedItem, "OVERLAY_IMG_ERR", "No se pudo cargar imagen superpuesta");
                scheduleNextScheduledBreak();
            };
            img.classList.remove("hidden");
            img.src = mediaUrl;
        } else {
            vid.muted = true;
            vid.loop = true;
            var started = false;
            vid.oncanplay = function () {
                if (started) return;
                started = true;
                vid.classList.remove("hidden");
                var p = vid.play();
                if (p && p.catch) p.catch(function () {});
                startDisplay();
            };
            vid.onerror = function () {
                if (started) return;
                // Si el enlace de Drive en realidad es una imagen o GIF, reintentar como <img>
                if (driveId) {
                    img.onload = startDisplay;
                    img.onerror = function () {
                        reportVideoFailure(schedItem, "OVERLAY_ERR", "No se pudo cargar animación superpuesta");
                        scheduleNextScheduledBreak();
                    };
                    img.classList.remove("hidden");
                    img.src = mediaUrl;
                    return;
                }
                reportVideoFailure(schedItem, "OVERLAY_VID_ERR", "No se pudo cargar animación superpuesta");
                scheduleNextScheduledBreak();
            };
            vid.src = mediaUrl;
            try { vid.load(); } catch (e) {}
        }
    }

    function finishScheduledBreak() {
        if (!state.inScheduled) return;
        if (state.driveTimer) {
            window.clearTimeout(state.driveTimer);
            state.driveTimer = null;
        }
        var txMode = (state.config && state.config.design_settings && state.config.design_settings.scheduled_transition) || "random";

        // Si hay más promocionales continuos en el mismo bloque, reproducir el siguiente sin volver a la playlist
        if (state.scheduledBlockQueue && state.scheduledBlockQueue.length > 0) {
            var nextInBlock = state.scheduledBlockQueue.shift();
            if (nextInBlock) {
                runVideoTransition(txMode, function () {
                    state.currentItem = nextInBlock;
                    state.currentKind = nextInBlock.kind;
                    updateVideoBadge(nextInBlock);
                    if (nextInBlock.kind === "youtube") {
                        playYoutube(nextInBlock);
                    } else if (nextInBlock.kind === "drive_preview") {
                        playDrivePreview(nextInBlock);
                    } else {
                        playDirect(nextInBlock);
                    }
                });
                return;
            }
        }

        state.inScheduled = false;
        runVideoTransition(txMode, function () {
            var driveFrame = $("drive-frame");
            if (driveFrame) {
                driveFrame.src = "about:blank";
                driveFrame.classList.add("hidden");
            }
            var filePlayer = $("file-player");
            if (filePlayer) {
                try {
                    filePlayer.pause();
                    filePlayer.classList.add("hidden");
                    filePlayer.removeAttribute("src");
                    filePlayer.load();
                } catch (e) {}
            }
            state.videoIndex = state.scheduledResumeIndex % Math.max(1, state.queue.length);
            var resumeItem = state.queue[state.videoIndex];
            var resumePos = state.scheduledResumePos || 0;
            state.scheduledResumePos = 0;

            if (resumeItem && resumeItem.kind === "youtube" && state.player && state.playerReady && resumeItem.id) {
                var yt = $("yt-player");
                if (yt) yt.classList.remove("hidden");
                state.currentItem = resumeItem;
                state.currentKind = "youtube";
                updateVideoBadge(resumeItem);
                try {
                    var loadedId = state.player.getVideoData ? (state.player.getVideoData() || {}).video_id : null;
                    if (loadedId && loadedId === resumeItem.id) {
                        state.player.playVideo();
                    } else {
                        state.player.loadVideoById({ videoId: resumeItem.id, startSeconds: Math.floor(resumePos) });
                        state.player.playVideo();
                    }
                } catch (e) {
                    playCurrent();
                }
            } else {
                playCurrent();
            }
            scheduleNextScheduledBreak();
        });
    }

    /* ---------------------------------------------------------------------
       Alertas
       --------------------------------------------------------------------- */

    function handleAlert(alert) {
        if (!alert) {
            hideAlert();
            return;
        }
        var id = alert.id || (alert.subject + "|" + alert.body);
        if (id === state.activeAlertId) return;
        state.activeAlertId = id;
        showAlert(alert);
    }

    function showAlert(alert) {
        var rail = $("alert-rail");
        var subject = $("alert-subject");
        var body = $("alert-body");
        var progress = $("alert-progress-bar");
        if (!rail || !body) return;

        subject.textContent = alert.subject || "AVISO IMPORTANTE";
        body.textContent = alert.body || "";
        rail.classList.add("is-visible");

        var duration = Number(alert.duration || 20);
        if (!isFinite(duration) || duration < 5) duration = 20;

        if (progress) {
            progress.classList.remove("is-running");
            progress.style.animationDuration = "";
            void progress.offsetWidth;
            progress.style.animationDuration = duration + "s";
            progress.classList.add("is-running");
        }

        if (state.alertTimer) window.clearTimeout(state.alertTimer);
        state.alertTimer = window.setTimeout(function () {
            hideAlert();
        }, duration * 1000);

        // Confirmar lectura en Odoo para que la alerta no se repita en próximos ciclos
        if (!previewCompanyId && alert.id) {
            fetch(API_URL + "/devices/" + encodeURIComponent(state.uuid) + "/ack-alert", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ alert_id: alert.id })
            }).catch(function () { });
        }
    }

    function hideAlert() {
        var rail = $("alert-rail");
        if (rail) rail.classList.remove("is-visible");
        if (state.alertTimer) {
            window.clearTimeout(state.alertTimer);
            state.alertTimer = null;
        }
    }

    /* ---------------------------------------------------------------------
       Ping / identificación
       --------------------------------------------------------------------- */

    function handlePing(data) {
        if (!data.ping_command) return;
        var now = Date.now();
        if (now - state.lastPingAt < 10000) return;
        state.lastPingAt = now;

        var overlay = $("ping-overlay");
        var name = $("ping-device-name");
        if (name) name.textContent = data.name || state.uuid;
        if (!overlay) return;
        overlay.classList.remove("hidden");
        if (state.pingTimer) window.clearTimeout(state.pingTimer);
        state.pingTimer = window.setTimeout(function () {
            overlay.classList.add("hidden");
        }, 9000);
    }

    /* ---------------------------------------------------------------------
       Overlays de registro / suspensión
       --------------------------------------------------------------------- */

    function hideOverlay(id) {
        var el = $(id);
        if (el) el.classList.add("hidden");
    }

    function showSuspended(reason) {
        if (previewCompanyId) return;
        // Pausar reproducción y timers para no consumir audio/ancho de banda detrás del telón
        try { if (state.player && state.playerReady) state.player.pauseVideo(); } catch (e) { }
        var filePlayer = $("file-player");
        if (filePlayer) { try { filePlayer.pause(); } catch (e) { } }
        var prioVideo = $("priority-video");
        if (prioVideo) { try { prioVideo.pause(); } catch (e) { } }
        if (state.slideTimer) { window.clearInterval(state.slideTimer); state.slideTimer = null; }
        if (state.adTimer) { window.clearInterval(state.adTimer); state.adTimer = null; }
        if (state.fallbackTimer) { window.clearInterval(state.fallbackTimer); state.fallbackTimer = null; }

        hideOverlay("registration-overlay");
        var el = $("kill-switch");
        if (el) {
            if (reason) {
                var desc = el.querySelector("p");
                if (desc) desc.textContent = reason;
            }
            el.classList.remove("hidden");
        }
        var splash = $("splash");
        if (splash) splash.classList.add("is-hidden");
    }

    function showRegistration(message) {
        if (previewCompanyId) return;
        var overlay = $("registration-overlay");
        var uuid = $("device-uuid-display");
        var status = $("reg-status");
        if (!overlay) return;

        overlay.classList.remove("hidden");
        if (uuid) uuid.textContent = state.uuid;
        if (status && message) {
            status.textContent = message;
            status.className = "reg-status";
        } else if (status && (!status.textContent || status.textContent.indexOf("Sin conexión") !== -1 || status.textContent.indexOf("Reconectando") !== -1)) {
            status.textContent = "Esperando vinculación…";
            status.className = "reg-status";
        }

        var splash = $("splash");
        if (splash) splash.classList.add("is-hidden");
        var codeInput = $("reg-code-input");
        if (codeInput && document.activeElement !== codeInput) {
            window.setTimeout(function () { codeInput.focus(); }, 150);
        }
    }

    function submitRegistration() {
        var input = $("reg-code-input");
        var status = $("reg-status");
        if (!input) return;
        var code = String(input.value || "").replace(/\D/g, "");
        if (code.length !== 6) {
            setRegisterStatus("Ingresa los 6 dígitos del código.", true);
            return;
        }

        setRegisterStatus("Vinculando pantalla…", false);

        fetch(API_URL + "/devices/validate-code?code=" + encodeURIComponent(code) + "&device_uuid=" + encodeURIComponent(state.uuid), {
            method: "POST"
        })
            .then(function (response) {
                return response.json().catch(function () {
                    return {};
                }).then(function (data) {
                    return { ok: response.ok, status: response.status, data: data };
                });
            })
            .then(function (result) {
                if (result.ok) {
                    setRegisterStatus("¡Pantalla vinculada! Cargando contenido…", false, true);
                    hideOverlay("registration-overlay");
                    state.lastUpdated = null;
                    state.config = null;
                    fetchConfig();
                    return;
                }
                if (result.data && result.data.detail === "DEVICE_BLOCKED_FREE_TRIAL_USED") {
                    setRegisterStatus("Esta pantalla ya utilizó su prueba gratuita. Suscríbete para continuar.", true);
                } else {
                    setRegisterStatus("Código inválido o expirado. Intenta de nuevo.", true);
                }
            })
            .catch(function () {
                setRegisterStatus("No se pudo conectar con el servidor. Reintenta.", true);
            });
    }

    function setRegisterStatus(text, isError, isOk) {
        var status = $("reg-status");
        if (!status) return;
        status.textContent = text;
        status.className = "reg-status" + (isError ? " is-error" : "") + (isOk ? " is-ok" : "");
    }

    /* ---------------------------------------------------------------------
       Actualizaciones en vivo desde el panel (iframe)
       --------------------------------------------------------------------- */

    function handlePreviewMessage(payload) {
        if (!payload || typeof payload !== "object") return;
        var merged = Object.assign({}, state.config || {}, payload);
        ["design_settings", "sidebar_content", "bottom_bar_content", "video_playlist", "scheduled_videos", "menus"].forEach(function (key) {
            if (merged[key] && typeof merged[key] === "string") {
                merged[key] = parseJson(merged[key], key === "bottom_bar_content" ? {} : []);
            }
        });
        applyConfig(merged, true);
    }

    /* ---------------------------------------------------------------------
       Arranque
       --------------------------------------------------------------------- */

    /* ---------------------------------------------------------------------
       Control remoto: cambiar temporalmente el video de YouTube
       --------------------------------------------------------------------- */
    function showYoutubeControl() {
        if (!state.config || !state.config.allow_youtube_control) {
            return;
        }
        if (window.VScreenSNative && typeof window.VScreenSNative.openYouTubeTV === "function") {
            try {
                if (state.player && state.playerReady && typeof state.player.pauseVideo === "function") {
                    state.player.pauseVideo();
                }
                var fp = $("file-player");
                if (fp) fp.pause();
            } catch (e) { }

            var stage = $("main-stage");
            var rect = stage ? stage.getBoundingClientRect() : { left: 0, top: 0, width: window.innerWidth, height: window.innerHeight };
            state.manualOverride = { kind: "native_yt" };
            window.VScreenSNative.openYouTubeTV(
                Math.round(rect.left),
                Math.round(rect.top),
                Math.round(rect.width),
                Math.round(rect.height)
            );
            scheduleOverrideTimeout();
            return;
        }
        var overlay = $("yt-control");
        if (!overlay) return;
        overlay.classList.remove("hidden");
        var input = $("yt-control-input");
        if (input) {
            input.focus();
        }
        var msg = $("yt-control-msg");
        if (msg) msg.textContent = "";
    }

    function hideYoutubeControl() {
        var overlay = $("yt-control");
        if (overlay) overlay.classList.add("hidden");
    }

    function scheduleOverrideTimeout() {
        if (state.overrideTimer) {
            window.clearTimeout(state.overrideTimer);
        }
        var minutes = Number(state.config && state.config.youtube_control_minutes) || 30;
        state.overrideTimer = window.setTimeout(clearYoutubeOverride, Math.max(1, minutes) * 60000);
    }

    function loadRelatedForVideo(videoId) {
        if (!videoId) return;
        fetch(API_URL + "/tv/youtube-related?v=" + encodeURIComponent(videoId))
            .then(function (r) { return r.ok ? r.json() : { items: [] }; })
            .then(function (data) {
                if (data && Array.isArray(data.items) && data.items.length) {
                    state.ytRelatedQueue = data.items;
                }
            })
            .catch(function () { });
    }

    function selectYoutubeVideo(videoId, titleText) {
        if (!videoId) return;
        var item = {
            raw: "https://www.youtube.com/watch?v=" + videoId,
            url: "https://www.youtube.com/watch?v=" + videoId,
            kind: "youtube",
            id: videoId,
            title: titleText || "YouTube",
            scheduled: false
        };
        state.manualOverride = item;
        state.currentItem = item;
        var ytEl = $("yt-player");
        if (ytEl) ytEl.classList.add("is-interactive");
        hideYoutubeControl();
        hideFallback();
        playYoutube(item);
        updateVideoBadge(item);
        scheduleOverrideTimeout();
        loadRelatedForVideo(videoId);
    }

    function playRelatedNext() {
        if (!state.manualOverride) return;
        if (state.ytRelatedQueue && state.ytRelatedQueue.length) {
            var next = state.ytRelatedQueue.shift();
            if (next && next.videoId) {
                selectYoutubeVideo(next.videoId, next.title);
                return;
            }
        }
        clearYoutubeOverride();
    }

    function renderYoutubeSearchResults(items) {
        var box = $("yt-search-results");
        if (!box) return;
        box.innerHTML = "";
        if (!items || !items.length) {
            return;
        }
        items.forEach(function (v) {
            var btn = document.createElement("button");
            btn.type = "button";
            btn.className = "yt-result-item";

            var wrap = document.createElement("div");
            wrap.className = "yt-result-thumb-wrap";
            var img = document.createElement("img");
            img.className = "yt-result-thumb";
            img.src = v.thumbnail || ("https://i.ytimg.com/vi/" + v.videoId + "/hqdefault.jpg");
            img.alt = v.title || "";
            wrap.appendChild(img);

            if (v.duration) {
                var dur = document.createElement("span");
                dur.className = "yt-result-dur";
                dur.textContent = v.duration;
                wrap.appendChild(dur);
            }
            btn.appendChild(wrap);

            var title = document.createElement("div");
            title.className = "yt-result-title";
            title.textContent = v.title || "Video";
            btn.appendChild(title);

            if (v.channel) {
                var chan = document.createElement("div");
                chan.className = "yt-result-chan";
                chan.textContent = v.channel;
                btn.appendChild(chan);
            }

            btn.addEventListener("click", function () {
                var rest = items.filter(function (x) { return x.videoId !== v.videoId; });
                state.ytRelatedQueue = rest;
                selectYoutubeVideo(v.videoId, v.title);
            });
            box.appendChild(btn);
        });
    }

    function playYoutubeOverride() {
        if (!state.config || !state.config.allow_youtube_control) {
            hideYoutubeControl();
            return;
        }
        var input = $("yt-control-input");
        var value = input ? input.value.trim() : "";
        var msg = $("yt-control-msg");
        if (!value) {
            if (msg) msg.textContent = "Escribe el nombre del video o pega una URL de YouTube.";
            return;
        }
        var id = extractYoutubeId(value);
        if (id) {
            selectYoutubeVideo(id, "YouTube");
            return;
        }
        if (msg) msg.textContent = "Buscando en YouTube…";
        fetch(API_URL + "/tv/youtube-search?q=" + encodeURIComponent(value))
            .then(function (r) { return r.json(); })
            .then(function (data) {
                var items = (data && data.items) || [];
                if (!items.length) {
                    if (msg) msg.textContent = "No se encontraron videos. Intenta otra búsqueda.";
                    renderYoutubeSearchResults([]);
                    return;
                }
                if (msg) msg.textContent = "Selecciona un video con el control remoto:";
                renderYoutubeSearchResults(items);
                var firstResult = document.querySelector("#yt-search-results .yt-result-item");
                if (firstResult) firstResult.focus();
            })
            .catch(function () {
                if (msg) msg.textContent = "No se pudo buscar en YouTube. Reintenta.";
            });
    }

    function startVoiceSearch() {
        var msg = $("yt-control-msg");
        var SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
        if (!SpeechRec) {
            var input = $("yt-control-input");
            if (input) input.focus();
            if (msg) msg.textContent = "Usa el micrófono del teclado de tu TV para dictar la búsqueda.";
            return;
        }
        try {
            var rec = new SpeechRec();
            rec.lang = "es-VE";
            rec.interimResults = false;
            rec.maxAlternatives = 1;
            if (msg) msg.textContent = "Escuchando… habla ahora";
            rec.onresult = function (event) {
                var texto = event.results[0][0].transcript;
                var inp = $("yt-control-input");
                if (inp) inp.value = texto;
                playYoutubeOverride();
            };
            rec.onerror = function () {
                if (msg) msg.textContent = "No se detectó voz. Puedes escribir o usar el micrófono del teclado del TV.";
            };
            rec.start();
        } catch (err) {
            if (msg) msg.textContent = "Usa el micrófono del teclado de tu TV.";
        }
    }

    function clearYoutubeOverride() {
        var hadOverride = !!state.manualOverride;
        state.manualOverride = null;
        state.ytRelatedQueue = [];
        state.cuedId = null;
        var ytEl = $("yt-player");
        if (ytEl) ytEl.classList.remove("is-interactive");
        if (state.cueTimer) {
            window.clearInterval(state.cueTimer);
            state.cueTimer = null;
        }
        if (state.overrideTimer) {
            window.clearTimeout(state.overrideTimer);
            state.overrideTimer = null;
        }
        if (window.VScreenSNative && typeof window.VScreenSNative.closeYouTubeTV === "function") {
            try { window.VScreenSNative.closeYouTubeTV(); } catch (e) { }
        }
        hideYoutubeControl();
        if (hadOverride && state.config) {
            state.queueSignature = "";
            buildQueue(state.lastPlaylist, state.lastScheduled, state.config);
        }
    }

    window.__vscreensOpenSearch = showYoutubeControl;

    window.__vscreensOnYouTubeClosed = function () {
        state.manualOverride = null;
        state.ytRelatedQueue = [];
        if (state.overrideTimer) {
            window.clearTimeout(state.overrideTimer);
            state.overrideTimer = null;
        }
        if (state.config) {
            state.queueSignature = "";
            buildQueue(state.lastPlaylist, state.lastScheduled, state.config);
        }
    };

    window.__vscreensHandleBack = function () {
        var ytModal = $("yt-control");
        if (ytModal && !ytModal.classList.contains("hidden")) {
            hideYoutubeControl();
            return true;
        }
        return false;
    };

    function bindEvents() {
        updateClocks();
        window.setInterval(updateClocks, 1000);

        var sound = $("sound-toggle");
        if (sound) sound.addEventListener("click", toggleSound);

        var submit = $("reg-submit-btn");
        if (submit) submit.addEventListener("click", submitRegistration);

        var input = $("reg-code-input");
        if (input) {
            input.addEventListener("keydown", function (event) {
                if (event.key === "Enter") submitRegistration();
            });
        }

        var ytPlay = $("yt-control-play");
        if (ytPlay) ytPlay.addEventListener("click", playYoutubeOverride);
        var ytVoice = $("yt-control-voice");
        if (ytVoice) ytVoice.addEventListener("click", startVoiceSearch);
        var ytBack = $("yt-control-back");
        if (ytBack) ytBack.addEventListener("click", clearYoutubeOverride);
        var ytClose = $("yt-control-close");
        if (ytClose) ytClose.addEventListener("click", hideYoutubeControl);
        var ytTrigger = $("yt-search-trigger");
        if (ytTrigger) ytTrigger.addEventListener("click", showYoutubeControl);
        var ytInput = $("yt-control-input");
        if (ytInput) {
            ytInput.addEventListener("keydown", function (event) {
                if (event.key === "Enter") playYoutubeOverride();
                if (event.key === "Escape") hideYoutubeControl();
            });
        }

        document.addEventListener("click", function () {
            showSoundToggle();
        }, { once: true });

        var wasHidden = false;
        var handleAppResume = function () {
            if (document.hidden) {
                wasHidden = true;
                return;
            }
            if (!wasHidden) return;
            wasHidden = false;
            syncSoundButtonUI();
            showSoundToggle();
            if (state.currentKind === "youtube" && state.player && state.playerReady) {
                try {
                    if (!state.muted) {
                        state.player.unMute();
                        state.player.setVolume(100);
                    }
                    state.player.playVideo();
                } catch (e) {}
            } else if (state.currentKind === "direct") {
                var fp = $("file-player");
                if (fp && fp.paused) {
                    fp.muted = state.muted;
                    fp.play().catch(function () {
                        state.muted = true;
                        fp.muted = true;
                        syncSoundButtonUI();
                        showSoundToggle();
                        fp.play().catch(function () {});
                    });
                }
            }
        };
        document.addEventListener("visibilitychange", handleAppResume);
        window.addEventListener("vscreens:app_resumed", function () {
            wasHidden = true;
            handleAppResume();
        });

        window.addEventListener("message", function (event) {
            if (!previewCompanyId) return;
            var origin = String(event.origin || "");
            var allowedOrigin = origin === window.location.origin ||
                /^https:\/\/([a-z0-9-]+\.)?inverpave\.com$/i.test(origin) ||
                /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin);
            if (!allowedOrigin) return;
            var message = event.data;
            if (message && message.type === "PREVIEW_UPDATE") {
                handlePreviewMessage(message.payload);
            }
        });

        window.addEventListener("online", function () {
            state.lastUpdated = null;
            state.failedVideos = {};
            state.queueSignature = "";
            fetchConfig();
        });

        /* ========================================================================
           CONTROL REMOTO DE TV - TODAS LAS OPCIONES NATIVAS
           Permite control completo desde el control remoto del TV/dispositivo
           sin interferir con la escritura en inputs/modales
           ======================================================================== */
        var navIndex = -1;
        var navItems = [];

        function isTypingTarget(el) {
            if (!el) return false;
            var tag = (el.tagName || "").toUpperCase();
            return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
        }

        function refreshNavItems() {
            var scope = document;
            var regOverlay = $("registration-overlay");
            var ytModal = $("yt-control");
            if (regOverlay && !regOverlay.classList.contains("hidden")) {
                scope = regOverlay;
            } else if (ytModal && !ytModal.classList.contains("hidden")) {
                scope = ytModal;
            }
            navItems = Array.from(scope.querySelectorAll(
                "button, a, input, select, [role='button'], [tabindex='0']"
            )).filter(function (el) {
                var r = el.getBoundingClientRect();
                return r.width > 0 && r.height > 0 && !el.disabled;
            });
        }

        function navigateNav(delta) {
            refreshNavItems();
            if (navItems.length === 0) return;
            var cur = navItems.indexOf(document.activeElement);
            navIndex = cur >= 0 ? (cur + delta + navItems.length) % navItems.length : 0;
            var el = navItems[navIndex];
            if (el) {
                el.focus();
                el.scrollIntoView({ behavior: "smooth", block: "center" });
            }
        }

        function activateNav() {
            var el = document.activeElement;
            if (!el || el === document.body) {
                if (navItems.length > 0 && navIndex >= 0) {
                    el = navItems[navIndex];
                } else if (state.config && state.config.allow_youtube_control) {
                    showYoutubeControl();
                    return;
                } else {
                    return;
                }
            }
            if (el && typeof el.click === "function") {
                el.click();
            }
        }

        window.addEventListener("keydown", function (e) {
            var code = e.code || "";
            var key = (e.key || "").toLowerCase();
            var typing = isTypingTarget(document.activeElement);

            // Si el foco está en un campo de texto, solo permitir flechas arriba/abajo para cambiar de control
            if (typing) {
                if (code === "ArrowDown" || key === "arrowdown") {
                    e.preventDefault();
                    navigateNav(1);
                } else if (code === "ArrowUp" || key === "arrowup") {
                    e.preventDefault();
                    navigateNav(-1);
                } else if (code === "Escape" || key === "escape") {
                    document.activeElement.blur();
                }
                return;
            }

            /* ---------- Navegación con flechas ---------- */
            if (code === "ArrowDown" || key === "arrowdown") {
                e.preventDefault();
                navigateNav(1);
                return;
            }
            if (code === "ArrowUp" || key === "arrowup") {
                e.preventDefault();
                navigateNav(-1);
                return;
            }
            if (code === "ArrowRight" || key === "arrowright") {
                e.preventDefault();
                var ytOpenR = $("yt-control") && !$("yt-control").classList.contains("hidden");
                if (!ytOpenR && state.player && state.playerReady && (!document.activeElement || document.activeElement === document.body)) {
                    nextVideo();
                } else {
                    navigateNav(1);
                }
                return;
            }
            if (code === "ArrowLeft" || key === "arrowleft") {
                e.preventDefault();
                var ytOpenL = $("yt-control") && !$("yt-control").classList.contains("hidden");
                if (!ytOpenL && state.player && state.playerReady && (!document.activeElement || document.activeElement === document.body)) {
                    if (state.queue.length) {
                        state.videoIndex = (state.videoIndex - 1 + state.queue.length) % state.queue.length;
                        playCurrent();
                    }
                } else {
                    navigateNav(-1);
                }
                return;
            }

            /* ---------- Selección / Enter ---------- */
            if (code === "Enter" || key === "enter" || code === "NumpadEnter") {
                e.preventDefault();
                activateNav();
                return;
            }

            /* ---------- Retroceso / Back ---------- */
            if (code === "Escape" || key === "escape" || key === "back") {
                e.preventDefault();
                if (window.__vscreensHandleBack && window.__vscreensHandleBack()) {
                    return;
                }
                return;
            }

            /* ---------- Inicio / Home ---------- */
            if (code === "Home" || key === "home") {
                e.preventDefault();
                if (previewCompanyId) {
                    window.location.href = window.location.origin + "/?preview=" + encodeURIComponent(previewCompanyId) +
                        (previewToken ? "&pt=" + encodeURIComponent(previewToken) : "");
                } else {
                    window.location.href = window.location.origin + "/";
                }
                return;
            }

            /* ---------- Búsqueda ---------- */
            if (code === "Search" || key === "search" || (e.ctrlKey && key === "f")) {
                e.preventDefault();
                if (state.config && state.config.allow_youtube_control) {
                    showYoutubeControl();
                }
                return;
            }

            /* ---------- Búsqueda por voz (tecla dedicada Mic/VoiceSearch) ---------- */
            if (code === "VoiceSearch" || key === "voicesearch") {
                e.preventDefault();
                if (typeof webkitSpeechRecognition !== "undefined" || typeof SpeechRecognition !== "undefined") {
                    var SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
                    var rec = new SpeechRecognition();
                    rec.lang = "es-VE";
                    rec.interimResults = false;
                    rec.maxAlternatives = 1;
                    rec.onresult = function (event) {
                        var texto = event.results[0][0].transcript;
                        var inp = document.querySelector("input[type='search'], input[placeholder*='buscar' i]");
                        if (inp) { inp.value = texto; inp.dispatchEvent(new Event("input", { bubbles: true })); }
                    };
                    rec.onerror = function () { console.warn("Error de reconocimiento de voz"); };
                    rec.start();
                } else {
                    console.warn("SpeechRecognition no disponible en este navegador");
                }
                return;
            }

            /* ---------- Control de volumen / preamplificador ---------- */
            if (code === "VolumeUp" || key === "volumeup") {
                e.preventDefault();
                state.audioPreamp = Math.min(200, (state.audioPreamp || 100) + 10);
                applyAudioSettings();
                showVideoToast("🔊 Preamplificador: " + state.audioPreamp + "%", "info", 2000);
                return;
            }
            if (code === "VolumeDown" || key === "volumedown") {
                e.preventDefault();
                state.audioPreamp = Math.max(0, (state.audioPreamp || 100) - 10);
                applyAudioSettings();
                showVideoToast("🔉 Preamplificador: " + state.audioPreamp + "%", "info", 2000);
                return;
            }
            if (code === "VolumeMute" || key === "volumemute") {
                e.preventDefault();
                try {
                    if (state.player && state.playerReady) {
                        state.player.isMuted() ? state.player.unMute() : state.player.mute();
                    }
                } catch (err) { console.warn("Mute error", err); }
                return;
            }

            /* ---------- Control de reproducción YouTube ---------- */
            if (!state.player || !state.playerReady) return;

            // Siguiente video
            if (code === "MediaNextTrack" || key === "next") {
                e.preventDefault();
                nextVideo();
                return;
            }
            // Video anterior
            if (code === "MediaPreviousTrack" || key === "previous") {
                e.preventDefault();
                if (state.queue.length) {
                    state.videoIndex = (state.videoIndex - 1 + state.queue.length) % state.queue.length;
                    playCurrent();
                }
                return;
            }
            // Play / Pausa
            if (code === "MediaPlayPause" || key === "play" || key === " ") {
                e.preventDefault();
                try {
                    var ps = state.player.getPlayerState();
                    if (ps === 1) { state.player.pauseVideo(); }
                    else if (ps === 2) { state.player.playVideo(); }
                    else if (ps === -1 || ps === 5) { state.player.playVideo(); }
                } catch (err) { console.warn("YT play/pause error", err); }
                return;
            }
            // Detener
            if (code === "MediaStop" || key === "stop") {
                e.preventDefault();
                try { state.player.stopVideo(); } catch (err) { console.warn("YT stop error", err); }
                return;
            }
            // Teclas numéricas 1-9 para ir a video de la cola
            var num = parseInt(key);
            if (!isNaN(num) && num >= 1 && num <= 9 && state.queue && state.queue.length) {
                e.preventDefault();
                var idx = num - 1;
                if (idx < state.queue.length) {
                    state.videoIndex = idx;
                    playCurrent();
                }
                return;
            }
            // Tecla 0 para video al final
            if (key === "0" && state.queue && state.queue.length) {
                e.preventDefault();
                state.videoIndex = state.queue.length - 1;
                playCurrent();
                return;
            }
        });
    }

    function scheduleFrontendVersionCheck() {
        if (previewCompanyId) return;
        window.setInterval(function () {
            if (state.inScheduled || state.inPriority || state.manualOverride) return;
            fetch(window.location.pathname + "?vcheck=" + Date.now(), { cache: "no-store" })
                .then(function (r) { return r.ok ? r.text() : ""; })
                .then(function (html) {
                    if (!html) return;
                    var m = html.match(/client\.js\?v=([0-9.]+)/);
                    if (m && m[1] && m[1] !== VSCREENS_TV_VERSION) {
                        window.location.reload();
                    }
                })
                .catch(function () {});
        }, 120000);
    }

    function init() {
        window.__VScreenS = state;
        bindEvents();
        fetchConfig();
        scheduleFrontendVersionCheck();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", init);
    } else {
        init();
    }
})();
