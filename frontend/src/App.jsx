import {

  useEffect,

  useMemo,

  useRef,

  useState,

} from "react";

import "./App.css";
import { apiRequest } from "./api.js";

/* =========================================================

   ICONS

========================================================= */

function ShieldIcon({ size = 24 }) {

  return (

    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">

      <path d="M12 3L20 6V11C20 16.5 16.5 20 12 21C7.5 20 4 16.5 4 11V6L12 3Z" />

      <path d="M9 12L11 14L15.5 9.5" />

    </svg>

  );

}

function SearchIcon({ size = 20 }) {

  return (

    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round">

      <circle cx="10.8" cy="10.8" r="6.8" />

      <path d="M16 16L21 21" />

    </svg>

  );

}

function LockIcon({ size = 18 }) {

  return (

    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">

      <rect x="5" y="10" width="14" height="11" rx="2" />

      <path d="M8 10V7C8 4.8 9.8 3 12 3C14.2 3 16 4.8 16 7V10" />

    </svg>

  );

}

function TerminalIcon({ size = 18 }) {

  return (

    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">

      <path d="M4 5H20C20.6 5 21 5.4 21 6V18C21 18.6 20.6 19 20 19H4C3.4 19 3 18.6 3 18V6C3 5.4 3.4 5 4 5Z" />

      <path d="M7 9L10 12L7 15" />

      <path d="M12 15H17" />

    </svg>

  );

}

function RadarIcon({ size = 20 }) {

  return (

    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5">

      <circle cx="12" cy="12" r="8.5" />

      <circle cx="12" cy="12" r="4.5" />

      <path d="M12 12L18 7" />

      <circle cx="12" cy="12" r="1.2" fill="currentColor" />

    </svg>

  );

}

function CheckIcon({ size = 24 }) {

  return (

    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">

      <path d="M5 12L10 17L19 7" />

    </svg>

  );

}

function WarningIcon({ size = 24 }) {

  return (

    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">

      <path d="M12 4L21 20H3L12 4Z" />

      <path d="M12 9V14" />

      <circle cx="12" cy="17" r="0.8" fill="currentColor" />

    </svg>

  );

}

function readLocalHistory() {
  try {
    const saved = JSON.parse(localStorage.getItem("urlShieldHistory") || "[]");
    return Array.isArray(saved) ? saved : [];
  } catch {
    return [];
  }
}

function mapSavedScan(scan) {
  return {
    id: scan.scan_id ?? scan.id,
    scanId: scan.scan_id ?? scan.id,
    url: scan.url,
    status: scan.status,
    phishingProbability: Number(scan.phishing_probability),
    legitimateProbability: Number(scan.legitimate_probability),
    modelDetails: scan.model_details || {},
    scannedAt: scan.scanned_at
      ? new Date(scan.scanned_at).toLocaleString()
      : "Unavailable",
  };
}

function AuthPage({ mode, error, loading, onSubmit, onNavigate }) {
  const isSignUp = mode === "signup";
  const [form, setForm] = useState({
    full_name: "",
    email: "",
    password: "",
    confirm_password: "",
  });

  const update = (key) => (event) =>
    setForm((current) => ({ ...current, [key]: event.target.value }));

  return (
    <section className="auth-page">
      <form className="auth-card" onSubmit={(event) => onSubmit(event, form)}>
        <div className="xai-kicker">URL SHIELD ACCOUNT</div>
        <h1>{isSignUp ? "CREATE ACCOUNT" : "SIGN IN"}</h1>
        <p>
          {isSignUp
            ? "Create a secure account to keep your scan history and reports with you."
            : "Sign in to access your personal dashboard, scan history, and reports."}
        </p>

        {isSignUp && (
          <label className="auth-field">
            <span>FULL NAME</span>
            <input
              autoComplete="name"
              maxLength={100}
              minLength={2}
              onChange={update("full_name")}
              required
              value={form.full_name}
            />
          </label>
        )}

        <label className="auth-field">
          <span>EMAIL ADDRESS</span>
          <input
            autoComplete="email"
            maxLength={254}
            onChange={update("email")}
            required
            type="email"
            value={form.email}
          />
        </label>

        <label className="auth-field">
          <span>PASSWORD</span>
          <input
            autoComplete={isSignUp ? "new-password" : "current-password"}
            maxLength={128}
            minLength={isSignUp ? 12 : undefined}
            onChange={update("password")}
            required
            type="password"
            value={form.password}
          />
          {isSignUp && <small>Use at least 12 characters.</small>}
        </label>

        {isSignUp && (
          <label className="auth-field">
            <span>CONFIRM PASSWORD</span>
            <input
              autoComplete="new-password"
              maxLength={128}
              onChange={update("confirm_password")}
              required
              type="password"
              value={form.confirm_password}
            />
          </label>
        )}

        {error && <div className="auth-error" role="alert">{error}</div>}

        <button className="auth-submit" disabled={loading} type="submit">
          {loading
            ? "PLEASE WAIT..."
            : isSignUp
              ? "CREATE ACCOUNT"
              : "SIGN IN"}
        </button>

        <div className="auth-switch">
          {isSignUp ? "Already registered?" : "New to URL Shield?"}{" "}
          <button
            onClick={() => onNavigate(isSignUp ? "signin" : "signup")}
            type="button"
          >
            {isSignUp ? "Sign in" : "Create account"}
          </button>
        </div>
      </form>
    </section>
  );
}

/* =========================================================

   HELPERS

========================================================= */

function validateURL(value) {

  const trimmed = value.trim();

  if (!trimmed) return "Please enter a URL.";

  if (/\s/.test(trimmed)) return "Invalid URL. Please enter a valid website URL.";

  try {

    const normalized = /^https?:\/\//i.test(trimmed)

      ? trimmed

      : `https://${trimmed}`;

    const parsed = new URL(normalized);

    if (!["http:", "https:"].includes(parsed.protocol)) {

      return "Only HTTP and HTTPS URLs are supported.";

    }

    if (!parsed.hostname) {

      return "Invalid URL. Please enter a valid website URL.";

    }

    const hostname = parsed.hostname;

    const isIPv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);

    const isDomain = hostname.includes(".") || hostname === "localhost";

    if (!isIPv4 && !isDomain) {

      return "Invalid URL. Please enter a valid website URL.";

    }

    return "";

  } catch {

    return "Invalid URL. Please enter a valid website URL.";

  }

}

function formatFeatureName(name) {

  return String(name)

    .replace(/_/g, " ")

    .replace(/([a-z])([A-Z])/g, "$1 $2")

    .replace(/\b\w/g, (letter) => letter.toUpperCase());

}

function formatFeatureValue(value) {

  if (typeof value === "boolean") {

    return value ? "Detected" : "Not detected";

  }

  if (value === null || value === undefined) {

    return "N/A";

  }

  if (typeof value === "number") {

    return Number.isInteger(value)

      ? String(value)

      : value.toFixed(3);

  }

  if (Array.isArray(value)) {

    return value.length ? value.join(", ") : "None";

  }

  if (typeof value === "object") {

    return JSON.stringify(value);

  }

  return String(value);

}

function getFeatureEntries(features) {

  if (!features || typeof features !== "object" || Array.isArray(features)) {
    return [];
  }

  return Object.entries(features).map(([name, value]) => ({ name, value }));

}

/* =========================================================

   PARTICLE NETWORK

========================================================= */

function ParticleNetwork() {

  const canvasRef = useRef(null);

  useEffect(() => {

    const canvas = canvasRef.current;

    if (!canvas) return;

    const context = canvas.getContext("2d");

    if (!context) return;

    let animationFrame;

    let width = 0;

    let height = 0;

    let particles = [];

    const mouse = {

      x: -1000,

      y: -1000,

      active: false,

    };

    const resize = () => {

      const ratio = Math.min(window.devicePixelRatio || 1, 2);

      width = window.innerWidth;

      height = window.innerHeight;

      canvas.width = width * ratio;

      canvas.height = height * ratio;

      canvas.style.width = `${width}px`;

      canvas.style.height = `${height}px`;

      context.setTransform(ratio, 0, 0, ratio, 0, 0);

      const count = width < 700 ? 32 : 65;

      particles = Array.from({ length: count }, () => ({

        x: Math.random() * width,

        y: Math.random() * height,

        vx: (Math.random() - 0.5) * 0.22,

        vy: (Math.random() - 0.5) * 0.22,

        radius: Math.random() * 1.3 + 0.5,

      }));

    };

    const handlePointerMove = (event) => {

      mouse.x = event.clientX;

      mouse.y = event.clientY;

      mouse.active = true;

    };

    const handlePointerLeave = () => {

      mouse.active = false;

    };

    const draw = () => {

      context.clearRect(0, 0, width, height);

      particles.forEach((particle) => {

        const dx = mouse.x - particle.x;

        const dy = mouse.y - particle.y;

        const distance = Math.sqrt(dx * dx + dy * dy);

        if (mouse.active && distance < 170) {

          particle.x += (dx / Math.max(distance, 1)) * 0.18;

          particle.y += (dy / Math.max(distance, 1)) * 0.18;

        }

        particle.x += particle.vx;

        particle.y += particle.vy;

        if (particle.x < -20) particle.x = width + 20;

        if (particle.x > width + 20) particle.x = -20;

        if (particle.y < -20) particle.y = height + 20;

        if (particle.y > height + 20) particle.y = -20;

      });

      for (let i = 0; i < particles.length; i++) {

        const a = particles[i];

        context.beginPath();

        context.arc(a.x, a.y, a.radius, 0, Math.PI * 2);

        context.fillStyle = "rgba(85,223,255,0.45)";

        context.fill();

        for (let j = i + 1; j < particles.length; j++) {

          const b = particles[j];

          const dx = a.x - b.x;

          const dy = a.y - b.y;

          const distance = Math.sqrt(dx * dx + dy * dy);

          if (distance < 125) {

            const opacity = (1 - distance / 125) * 0.12;

            context.beginPath();

            context.moveTo(a.x, a.y);

            context.lineTo(b.x, b.y);

            context.strokeStyle = `rgba(85,223,255,${opacity})`;

            context.lineWidth = 0.6;

            context.stroke();

          }

        }

        if (mouse.active) {

          const dx = mouse.x - a.x;

          const dy = mouse.y - a.y;

          const distance = Math.sqrt(dx * dx + dy * dy);

          if (distance < 170) {

            context.beginPath();

            context.moveTo(a.x, a.y);

            context.lineTo(mouse.x, mouse.y);

            context.strokeStyle = `rgba(165,255,82,${(1 - distance / 170) * 0.16})`;

            context.lineWidth = 0.7;

            context.stroke();

          }

        }

      }

      animationFrame = requestAnimationFrame(draw);

    };

    resize();

    draw();

    window.addEventListener("resize", resize);

    window.addEventListener("pointermove", handlePointerMove);

    window.addEventListener("pointerleave", handlePointerLeave);

    return () => {

      cancelAnimationFrame(animationFrame);

      window.removeEventListener("resize", resize);

      window.removeEventListener("pointermove", handlePointerMove);

      window.removeEventListener("pointerleave", handlePointerLeave);

    };

  }, []);

  return <canvas ref={canvasRef} className="particle-network" />;

}

/* =========================================================

   MAIN APP

========================================================= */

function App() {

  const [url, setUrl] = useState("");

  const [result, setResult] = useState(null);

  const [scanHistory, setScanHistory] = useState([]);

  const [historyHasMore, setHistoryHasMore] = useState(false);

  const [historyLoadingMore, setHistoryLoadingMore] = useState(false);

  const [user, setUser] = useState(null);

  const [authReady, setAuthReady] = useState(false);

  const [page, setPage] = useState("home");

  const [dashboardData, setDashboardData] = useState(null);

  const [authError, setAuthError] = useState("");

  const [authLoading, setAuthLoading] = useState(false);

  const [loading, setLoading] = useState(false);

  const [inputError, setInputError] = useState("");

  const [scanStage, setScanStage] = useState(0);

  const [scanLines, setScanLines] = useState([]);

  const [scanComplete, setScanComplete] = useState(false);

  const scanMessages = useMemo(

    () => [

      "INITIALIZING THREAT ANALYSIS",

      "PARSING TARGET URL",

      "EXTRACTING URL FEATURES",

      "ANALYZING DOMAIN STRUCTURE",

      "INSPECTING URL PARAMETERS",

      "RUNNING MACHINE LEARNING CLASSIFIER",

      "CALCULATING THREAT PROBABILITY",

      "GENERATING FINAL VERDICT",

    ],

    []

  );

  const refreshAccountData = async () => {
    const [dashboard, history] = await Promise.all([
      apiRequest("/dashboard"),
      apiRequest("/history?limit=200"),
    ]);
    setDashboardData(dashboard);
    setScanHistory(history.scans.map(mapSavedScan));
    setHistoryHasMore(history.has_more);
  };

  useEffect(() => {
    let active = true;
    const restoreSession = async () => {
      try {
      let response;
      try {
        response = await apiRequest("/auth/me");
      } catch (error) {
        if (active) {
          console.error("Could not restore the account session:", error);
          setUser(null);
          setScanHistory(readLocalHistory());
        }
      }

      if (!active) return;
      setUser(response?.user || null);
      if (response?.user) {
        try {
          const [dashboard, history] = await Promise.all([
            apiRequest("/dashboard"),
            apiRequest("/history?limit=200"),
          ]);
          if (!active) return;
          setDashboardData(dashboard);
          setScanHistory(history.scans.map(mapSavedScan));
          setHistoryHasMore(history.has_more);
        } catch (error) {
          if (active) {
            console.error("Could not load personal account data:", error);
            setScanHistory([]);
            setHistoryHasMore(false);
          }
        }
      } else if (active) {
          setScanHistory(readLocalHistory());
          setHistoryHasMore(false);
      }
      } finally {
        if (active) setAuthReady(true);
      }
    };
    restoreSession();
    return () => {
      active = false;
    };
  }, []);

  const handleAuthSubmit = async (event, form) => {
    event.preventDefault();
    setAuthError("");
    setAuthLoading(true);
    const signingUp = page === "signup";
    try {
      const response = await apiRequest(signingUp ? "/auth/register" : "/auth/login", {
        method: "POST",
        body: signingUp
          ? form
          : { email: form.email, password: form.password },
      });
      setScanHistory([]);
      setHistoryHasMore(false);
      setDashboardData(null);
      setUser(response.user);
      setPage("dashboard");
      try {
        await refreshAccountData();
      } catch (error) {
        console.error("Could not load account data after sign in:", error);
        setScanHistory([]);
        setHistoryHasMore(false);
        setDashboardData(null);
      }
    } catch (error) {
      setAuthError(error.message);
    } finally {
      setAuthLoading(false);
    }
  };

  const handleLogout = async () => {
    try {
      await apiRequest("/auth/logout", { method: "POST" });
      setUser(null);
      setDashboardData(null);
      setScanHistory(readLocalHistory());
      setHistoryHasMore(false);
      setResult(null);
      setPage("home");
    } catch (error) {
      window.alert(error.message || "Could not sign out. Try again.");
    }
  };

  const navigateToSection = (sectionId) => {
    setPage("home");
    window.setTimeout(() => {
      document.getElementById(sectionId)?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    }, 0);
  };

  const downloadReportFor = async (scan) => {
    try {
      let reportData = scan;
      if (scan.scanId) {
        const response = await apiRequest(`/history/${scan.scanId}/report`);
        reportData = mapSavedScan(response.report);
      }
      const { downloadScanReport } = await import("./scanReport.js");
      downloadScanReport(reportData);
    } catch (error) {
      window.alert(error.message || "Unable to generate the PDF report.");
    }
  };

  const loadMoreHistory = async () => {
    if (!user || historyLoadingMore || !historyHasMore) return;
    setHistoryLoadingMore(true);
    try {
      const pageData = await apiRequest(`/history?limit=200&offset=${scanHistory.length}`);
      const nextPage = pageData.scans.map(mapSavedScan);
      setScanHistory((current) => {
        const seen = new Set(current.map((item) => item.id));
        return [...current, ...nextPage.filter((item) => !seen.has(item.id))];
      });
      setHistoryHasMore(pageData.has_more);
    } catch (error) {
      window.alert(error.message || "Could not load older scans.");
    } finally {
      setHistoryLoadingMore(false);
    }
  };

  const openHistoryScan = (item) => {
    setPage("home");
    setUrl(item.url);
    setResult({
      type: "success",
      url: item.url,
      status: item.status,
      phishingProbability: Number(item.phishingProbability),
      legitimateProbability: Number(item.legitimateProbability),
      modelDetails: item.modelDetails || {},
      scannedAt: item.scannedAt || "Unavailable",
      scanId: item.scanId || null,
    });
    setInputError("");
    setLoading(false);
    setScanStage(8);
    setScanLines(scanMessages);
    setScanComplete(true);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  /* SCAN ANIMATION */

  useEffect(() => {

    if (!loading) return;

    let stage = 0;

    const interval = setInterval(() => {

      if (stage >= scanMessages.length - 1) {

        clearInterval(interval);

        return;

      }

      stage += 1;

      setScanStage(stage + 1);

      setScanLines((previous) => [

        ...previous,

        scanMessages[stage],

      ]);

    }, 390);

    return () => clearInterval(interval);

  }, [loading, scanMessages]);

  /* URL ANALYSIS */

  const checkURL = async () => {
    const validationError = validateURL(url);

    if (validationError) {
      setInputError(validationError);
      setResult(null);
      return;
    }

    setInputError("");
    setScanStage(0);
    setScanLines([]);
    setLoading(true);
    setResult(null);
    setScanComplete(false);

    try {
      const requestId = crypto.randomUUID();
      const data = await apiRequest("/predict", {
        method: "POST",
        body: {
          url: url.trim(),
          scan_id: requestId,
        },
      });

      const phishingProbability = Number(data.phishing_probability ?? 0);
      const legitimateProbability = Number(data.legitimate_probability ?? 0);
      const status = String(data.status || "").toUpperCase();
      const scannedAt = data.scanned_at
        ? new Date(data.scanned_at).toLocaleString()
        : new Date().toLocaleString();

      const scanResult = {
        type: "success",
        url: data.url || url.trim(),
        status,
        phishingProbability,
        legitimateProbability,
        scannedAt,
        scanId: data.scan_id || null,
        // Preserve the original model explanation data for history.
        modelDetails: data.model_details || {},
      };

      setScanStage(8);
      setScanLines(scanMessages);

      setTimeout(() => {
        setResult(scanResult);

        const historyItem = {
          id: scanResult.scanId || Date.now(),
          scanId: scanResult.scanId,
          url: scanResult.url,
          status: scanResult.status,
          phishingProbability: scanResult.phishingProbability,
          legitimateProbability: scanResult.legitimateProbability,
          modelDetails: scanResult.modelDetails,
          scannedAt: scanResult.scannedAt,
        };

        setScanHistory((previous) => {
          const updated = [
            historyItem,
            ...previous.filter((item) => item.id !== historyItem.id),
          ].slice(0, user ? 200 : 10);

          if (!scanResult.scanId) {
            try {
              localStorage.setItem("urlShieldHistory", JSON.stringify(updated));
            } catch (storageError) {
              console.error("Could not save scan history:", storageError);
            }
          }

          return updated;
        });

        if (scanResult.scanId && user) {
          apiRequest("/dashboard")
            .then(setDashboardData)
            .catch((dashboardError) => {
              console.error("Could not refresh dashboard totals:", dashboardError);
            });
        }

        setScanComplete(true);
        setLoading(false);
      }, 650);
    } catch (error) {
      setLoading(false);
      setScanComplete(false);

      setResult({
        type: "error",
        message:
          error.message ||
          "Could not connect to the phishing detection server.",
      });
    }
  };

  /* INPUT */

  const handleInputChange = (event) => {

    setUrl(event.target.value);

    setInputError("");

    setResult(null);

    setScanComplete(false);

  };

  const handleKeyDown = (event) => {

    if (event.key === "Enter" && !loading) {

      checkURL();

    }

  };

  /* RESULT STATES */

  const isPhishing = result?.status === "PHISHING";

  const isSuspicious = result?.status === "SUSPICIOUS";

  const isLegitimate = result?.status === "LEGITIMATE";

  const resultClass = isPhishing

    ? "threat-danger"

    : isSuspicious

      ? "threat-warning"

      : "threat-safe";

  const resultTitle = isPhishing

    ? "THREAT DETECTED"

    : isSuspicious

      ? "SUSPICIOUS TARGET"

      : "TARGET CLEARED";

  const resultSubtitle = isPhishing

    ? "Potential phishing characteristics detected."

    : isSuspicious

      ? "The URL contains characteristics requiring caution."

      : "The URL appears consistent with legitimate websites.";

  const riskLevel = isPhishing

    ? "HIGH RISK"

    : isSuspicious

      ? "MEDIUM RISK"

      : "LOW RISK";

  const resultIcon = isLegitimate

    ? <CheckIcon size={28} />

    : <WarningIcon size={28} />;

  /* URL BREAKDOWN */

  const urlDetails = useMemo(() => {

    if (!url) {

      return {

        protocol: "—",

        host: "—",

        path: "—",

        query: "—",

      };

    }

    try {

      const normalized = /^https?:\/\//i.test(url)

        ? url

        : `https://${url}`;

      const parsed = new URL(normalized);

      return {

        protocol: parsed.protocol.replace(":", "").toUpperCase(),

        host: parsed.hostname || "—",

        path: parsed.pathname || "/",

        query: parsed.search ? parsed.search.substring(0, 42) : "—",

      };

    } catch {

      return {

        protocol: "UNKNOWN",

        host: "UNKNOWN",

        path: "UNKNOWN",

        query: "—",

      };

    }

  }, [url]);

  /* XAI DATA */

  const modelDetails = result?.modelDetails || {};

  const originalModelProbability = Number(

    modelDetails.phishing_probability ?? result?.phishingProbability ?? 0

  );

  const originalFeatures = getFeatureEntries(modelDetails.features);

  const radarState = loading

    ? "radar-scanning"

    : result?.type === "success"

      ? resultClass

      : "radar-ready";

  return (

    <div className={`app ${loading ? "is-scanning" : ""} ${scanComplete ? "scan-complete" : ""} ${result?.type === "success" ? resultClass : ""}`}>

      <ParticleNetwork />

      <div className="background-grid" />

      <div className="background-noise" />

      <div className="ambient-orb orb-one" />

      <div className="ambient-orb orb-two" />

      {loading && (

        <div className="global-scan-beam">

          <div />

        </div>

      )}

      {/* NAVBAR */}

      <header className="navbar">

        <div className="nav-inner">

          <div className="brand">

            <div className="brand-mark">

              <ShieldIcon size={22} />

            </div>

            <div>

              <div className="brand-name">

                URL<span>SHIELD</span>

              </div>

              <div className="brand-subtitle">

                THREAT INTELLIGENCE SYSTEM

              </div>

            </div>

          </div>

          <div className="system-status">

            <span className="system-status-dot" />

            SYSTEM ONLINE

            <span className="system-divider">/</span>

            ML ENGINE READY

          </div>

          <nav className="account-actions" aria-label="Account navigation">
            {user ? (
              <>
                <button type="button" onClick={() => setPage("dashboard")}>DASHBOARD</button>
                <button type="button" onClick={() => navigateToSection("scan-history")}>HISTORY</button>
                <button type="button" onClick={() => navigateToSection("pdf-reports")}>PDF REPORTS</button>
                <details className="account-menu">
                  <summary title={user.email}>{user.full_name}</summary>
                  <div className="account-menu-panel">
                    <span>{user.email}</span>
                    <button className="account-logout" onClick={handleLogout} type="button">LOG OUT</button>
                  </div>
                </details>
              </>
            ) : (
              authReady ? (
                <>
                <button type="button" onClick={() => { setAuthError(""); setPage("signin"); }}>SIGN IN</button>
                <button className="account-signup" type="button" onClick={() => { setAuthError(""); setPage("signup"); }}>CREATE ACCOUNT</button>
                </>
              ) : (
                <span className="account-loading">CHECKING SESSION</span>
              )
            )}
          </nav>

        </div>

      </header>

      <main>

        {page === "signin" || page === "signup" ? (
          <AuthPage
            key={page}
            error={authError}
            loading={authLoading}
            mode={page}
            onNavigate={(nextPage) => {
              setAuthError("");
              setPage(nextPage);
            }}
            onSubmit={handleAuthSubmit}
          />
        ) : (
          <>
            {page === "dashboard" && user && (
              <section className="account-dashboard">
                <div className="dashboard-heading">
                  <div>
                    <div className="xai-kicker">PERSONAL SECURITY OVERVIEW</div>
                    <h1>WELCOME, {user.full_name.toUpperCase()}</h1>
                    <p>Your scans and reports are saved to your account.</p>
                  </div>
                  <span className="dashboard-session">ACCOUNT SECURE</span>
                </div>
                <div className="dashboard-stats">
                  <div><span>TOTAL SCANS</span><strong>{dashboardData?.stats?.total ?? 0}</strong></div>
                  <div><span>PHISHING DETECTED</span><strong>{dashboardData?.stats?.phishing ?? 0}</strong></div>
                  <div><span>LEGITIMATE RESULTS</span><strong>{dashboardData?.stats?.legitimate ?? 0}</strong></div>
                </div>
                <div className="dashboard-links">
                  <button onClick={() => navigateToSection("scan-history")} type="button">OPEN SCAN HISTORY <span>→</span></button>
                  <button onClick={() => navigateToSection("pdf-reports")} type="button">VIEW PDF REPORTS <span>→</span></button>
                </div>
                <div className="dashboard-recent">
                  <div className="dashboard-recent-heading">
                    <h2>RECENT ACTIVITY</h2>
                    <button onClick={() => navigateToSection("scan-history")} type="button">ALL SCANS →</button>
                  </div>
                  {dashboardData?.recent_scans?.length ? (
                    dashboardData.recent_scans.map((scan) => {
                      const savedScan = mapSavedScan(scan);
                      return (
                        <button className="dashboard-recent-row" key={savedScan.scanId} onClick={() => openHistoryScan(savedScan)} type="button">
                          <span>{savedScan.status}</span>
                          <strong>{savedScan.url}</strong>
                          <small>{savedScan.scannedAt}</small>
                        </button>
                      );
                    })
                  ) : (
                    <p className="dashboard-empty">Your completed scans will appear here.</p>
                  )}
                </div>
              </section>
            )}

        {/* HERO */}

        <section className="hero">

          <div className="hero-inner">

            <div className="hero-left">

              <div className="eyebrow">

                <span className="eyebrow-line" />

                AI-ASSISTED WEB SECURITY

                <span className="eyebrow-code">// 01</span>

              </div>

              <h1 className="hero-title">

                DON'T TRUST

                <span>THE LINK.</span>

              </h1>

              <div className="hero-title-accent">

                SCAN IT.

              </div>

              <p className="hero-description">

                URL Shield analyzes website addresses using machine learning

                to identify characteristics associated with legitimate,

                suspicious and phishing URLs.

              </p>

              <div className="hero-meta">

                <div>

                  <span>MODEL</span>

                  <strong>URL CLASSIFIER</strong>

                </div>

                <div>

                  <span>ANALYSIS</span>

                  <strong>LOCAL API</strong>

                </div>

                <div>

                  <span>STATUS</span>

                  <strong className="online-text">OPERATIONAL</strong>

                </div>

              </div>

            </div>

            {/* RADAR */}

            <div className="hero-radar">

              <div className={`radar-system ${radarState}`}>

                <div className="radar-hud hud-top-left">SYS // 01</div>

                <div className="radar-hud hud-top-right">LIVE</div>

                <div className="radar-hud hud-bottom-left">LAT // 00.00</div>

                <div className="radar-hud hud-bottom-right">SECURE</div>

                <div className="radar-ring ring-one" />

                <div className="radar-ring ring-two" />

                <div className="radar-ring ring-three" />

                <div className="radar-cross horizontal" />

                <div className="radar-cross vertical" />

                <div className="radar-sweep" />

                <div className="radar-core">

                  <div className="radar-core-inner">

                    {loading ? (

                      <RadarIcon size={34} />

                    ) : result?.type === "success" ? (

                      resultIcon

                    ) : (

                      <ShieldIcon size={34} />

                    )}

                  </div>

                </div>

                <span className="radar-point point-one" />

                <span className="radar-point point-two" />

                <span className="radar-point point-three" />

              </div>

              <div className="radar-label radar-label-top">

                THREAT SCANNER

              </div>

              <div className="radar-label radar-label-bottom">

                <span />

                {loading

                  ? `ANALYZING // ${scanStage}/8`

                  : result?.type === "success"

                    ? riskLevel

                    : "READY FOR TARGET"}

              </div>

            </div>

          </div>

        </section>

        {/* SCANNER */}

        <section className="scanner-section">

          <div className="scanner-container">

            <div className="scanner-topbar">

              <div className="scanner-title">

                <RadarIcon size={17} />

                TARGET ANALYSIS TERMINAL

              </div>

              <div className="scanner-status">

                <span />

                LOCAL ANALYSIS

                <LockIcon size={13} />

              </div>

            </div>

            <div className="scanner-body">

              <div className="target-area">

                <div className="target-label">TARGET URL</div>

                <div className={`target-input ${inputError ? "input-invalid" : ""}`}>

                  <span className="terminal-prompt">&gt;</span>

                  <SearchIcon size={17} />

                  <input

                    type="text"

                    value={url}

                    onChange={handleInputChange}

                    onKeyDown={handleKeyDown}

                    placeholder="https://example.com"

                    disabled={loading}

                    spellCheck="false"

                  />

                </div>

                {inputError && (

                  <div className="input-error">

                    <span>!</span>

                    {inputError}

                  </div>

                )}

                {!inputError && (

                  <div className="target-hint">

                    ENTER A COMPLETE WEBSITE ADDRESS

                    <span>PRESS ENTER TO SCAN</span>

                  </div>

                )}

              </div>

              <button

                className={`scan-button ${loading ? "scanning" : ""}`}

                onClick={checkURL}

                disabled={loading}

              >

                <span className="scan-button-inner">

                  {loading ? (

                    <>

                      <span className="button-loader" />

                      SCANNING TARGET

                    </>

                  ) : (

                    <>

                      INITIATE THREAT SCAN

                      <span className="button-arrow">→</span>

                    </>

                  )}

                </span>

              </button>

            </div>

            {/* URL BREAKDOWN */}

            <div className="target-breakdown">

              <div className="breakdown-header">

                <span>PARSED TARGET</span>

                <span>

                  {loading ? `ANALYZING // ${scanStage}/8` : "WAITING FOR SCAN"}

                </span>

              </div>

              <div className="breakdown-grid">

                <div className={scanStage >= 2 ? "feature-active" : ""}>

                  <span>PROTOCOL</span>

                  <strong>{urlDetails.protocol}</strong>

                </div>

                <div className={scanStage >= 3 ? "feature-active" : ""}>

                  <span>HOST</span>

                  <strong>{urlDetails.host}</strong>

                </div>

                <div className={scanStage >= 4 ? "feature-active" : ""}>

                  <span>PATH</span>

                  <strong>{urlDetails.path}</strong>

                </div>

                <div className={scanStage >= 5 ? "feature-active" : ""}>

                  <span>QUERY</span>

                  <strong>{urlDetails.query}</strong>

                </div>

              </div>

            </div>

            {/* SYSTEM LOG */}

            {(loading || scanLines.length > 0) && (

              <div className="scan-terminal">

                <div className="terminal-header">

                  <span>

                    <TerminalIcon size={14} />

                    SYSTEM LOG

                  </span>

                  <span>{loading ? "LIVE" : "COMPLETE"}</span>

                </div>

                <div className="terminal-lines">

                  {scanLines.map((line, index) => (

                    <div className="terminal-line" key={`${line}-${index}`}>

                      <span>[{String(index + 1).padStart(2, "0")}]</span>

                      {line}

                      {loading && index === scanLines.length - 1 && <i />}

                    </div>

                  ))}

                </div>

              </div>

            )}

          </div>

        </section>

        {/* RESULT */}

        {result?.type === "success" && (

          <section className="result-section">

            <div className={`threat-result ${resultClass}`}>

              <div className="result-glow" />

              <div className="result-glitch-layer" />

              <div className="result-header">

                <div className="result-icon-large">

                  {resultIcon}

                </div>

                <div className="result-heading">

                  <div className="result-kicker">THREAT SCAN COMPLETE</div>

                  <h2>{resultTitle}</h2>

                  <p>{resultSubtitle}</p>

                </div>

                <div className="result-risk">

                  <span>RISK LEVEL</span>

                  <strong>{riskLevel}</strong>

                </div>

              </div>

              <div className="verdict-line">

                <span />

                <div>ANALYZED TARGET</div>

                <code>{result.url}</code>

              </div>

              {/* MODEL PROBABILITIES */}

              <div className="probability-section">

                <div className="probability-title">

                  MODEL CONFIDENCE

                </div>

                <div className="probability-layout">

                  {/* DYNAMIC PHISHING RISK GAUGE */}

                  <div className={`risk-gauge ${resultClass}`}>

                    <div className="risk-gauge-visual">

                      <svg

                        viewBox="0 0 120 120"

                        className="risk-gauge-svg"

                        role="img"

                        aria-label={`Phishing probability ${result.phishingProbability.toFixed(2)} percent`}

                      >

                        <circle

                          className="risk-gauge-track"

                          cx="60"

                          cy="60"

                          r="52"

                        />

                        <circle

                          className="risk-gauge-progress"

                          cx="60"

                          cy="60"

                          r="52"

                          style={{

                            strokeDasharray: 326.73,

                            strokeDashoffset:

                              326.73 -

                              (326.73 *

                                Math.min(

                                  Math.max(Number(result.phishingProbability) || 0, 0),

                                  100

                                )) /

                                100,

                          }}

                        />

                      </svg>

                      <div className="risk-gauge-center">

                        <strong>

                          {(Number(result.phishingProbability) || 0).toFixed(1)}%

                        </strong>

                        <span>PHISHING RISK</span>

                      </div>

                    </div>

                    <div className="risk-gauge-caption">

                      <span>THREAT PROBABILITY</span>

                      <strong>{riskLevel}</strong>

                    </div>

                  </div>

                  {/* PROBABILITY BARS */}

                  <div className="probability-bars">

                    <div className="probability-row">

                      <div className="probability-label">

                        <span className="probability-dot phishing" />

                        <span>PHISHING PROBABILITY</span>

                        <strong>{result.phishingProbability.toFixed(2)}%</strong>

                      </div>

                      <div className="probability-track">

                        <div

                          className="probability-fill phishing-fill"

                          style={{

                            width: `${Math.min(Math.max(result.phishingProbability, 0), 100)}%`,

                          }}

                        />

                      </div>

                    </div>

                    <div className="probability-row">

                      <div className="probability-label">

                        <span className="probability-dot legitimate" />

                        <span>LEGITIMATE PROBABILITY</span>

                        <strong>{result.legitimateProbability.toFixed(2)}%</strong>

                      </div>

                      <div className="probability-track">

                        <div

                          className="probability-fill legitimate-fill"

                          style={{

                            width: `${Math.min(Math.max(result.legitimateProbability, 0), 100)}%`,

                          }}

                        />

                      </div>

                    </div>

                  </div>

                </div>

              </div>

              <div className="result-message">

                <div className="message-icon">

                  {isLegitimate ? <CheckIcon size={16} /> : <WarningIcon size={16} />}

                </div>

                <p>

                  {isPhishing

                    ? "This URL shows characteristics associated with phishing websites. Avoid entering passwords, payment information, or other sensitive data."

                    : isSuspicious

                      ? "This URL has characteristics that may be associated with suspicious websites. Verify the website carefully before entering sensitive information."

                      : "The model found the URL more consistent with legitimate websites. Always verify the website before sharing sensitive information."}

                </p>

              </div>

              {/* =================================================

                  EXPLAINABLE AI SECTION

              ================================================= */}

              <div className="xai-section">

                <div className="xai-heading">

                  <div>

                    <div className="xai-kicker">

                      MODEL INTERPRETABILITY

                    </div>

                    <h3>WHY THIS RESULT?</h3>

                    <p>

                      A breakdown of the model outputs and URL characteristics

                      used during this prediction.

                    </p>

                  </div>

                  <div className="xai-badge">

                    XAI ANALYSIS

                  </div>

                </div>

                {/* ORIGINAL RANDOM FOREST */}

                <div className="xai-model-grid xai-original-model-grid">

                  <div className="xai-model-card">

                    <span className="xai-card-label">

                      ORIGINAL RANDOM FOREST

                    </span>

                    <strong>

                      {originalModelProbability.toFixed(2)}%

                    </strong>

                    <span className="xai-card-description">

                      Phishing probability

                    </span>

                    <div className="xai-progress-track">

                      <div

                        className="xai-progress-fill xai-original-fill"

                        style={{

                          width: `${Math.min(Math.max(originalModelProbability, 0), 100)}%`,

                        }}

                      />

                    </div>

                  </div>

                </div>

                {/* ORIGINAL MODEL FEATURES */}

                <div className="xai-features">

                  <div className="xai-features-header">

                    <div>

                      <span className="xai-kicker">

                        FEATURE ANALYSIS

                      </span>

                      <h4>RANDOM FOREST FEATURES</h4>

                    </div>

                    <span className="xai-feature-count">

                      {originalFeatures.length} / 30 FEATURES

                    </span>

                  </div>

                  {originalFeatures.length === 30 ? (

                    <div className="xai-feature-grid">

                      {originalFeatures.map((feature, index) => {
                        const value = feature.value;

                        return (

                          <div

                            className="xai-feature-item"

                            key={`${feature.name}-${index}`}

                          >

                            <span className="xai-feature-name">

                              {formatFeatureName(feature.name)}

                            </span>

                            <strong>

                              {formatFeatureValue(value)}

                            </strong>

                          </div>

                        );

                      })}

                    </div>

                  ) : (

                    <div className="xai-empty">

                      The API did not return all 30 Random Forest feature values.

                    </div>

                  )}

                </div>

                <div className="xai-note">

                  This probability and the 30 feature values come from the

                  original Random Forest analysis. They

                  describe detected URL characteristics and do not guarantee

                  that a website is safe or malicious.

                </div>

              </div>

              <div className="report-download-row">
                <button
                  type="button"
                  className="report-download-button"
                  onClick={() => downloadReportFor(result)}
                >
                  <span aria-hidden="true">↓</span>
                  DOWNLOAD PDF REPORT
                </button>
              </div>

            </div>

          </section>

        )}

        {/* ==========================================
            SCAN HISTORY
        ========================================== */}
        <section className="history-section" id="scan-history">
          <div className="history-heading" id="pdf-reports">
            <div>
              <div className="section-eyebrow">RECENT ACTIVITY</div>
              <h2>
                SCAN <span>HISTORY.</span>
              </h2>
              <p>{user ? "Your saved URL analyses and PDF reports." : "Your recent URL analyses."}</p>
            </div>

            {scanHistory.length > 0 && (
              <button
                type="button"
                className="history-clear"
                onClick={async () => {
                  try {
                    if (user) {
                      await apiRequest("/history", { method: "DELETE" });
                      setDashboardData((current) => current ? {
                        ...current,
                        stats: { total: 0, phishing: 0, legitimate: 0 },
                        recent_scans: [],
                      } : current);
                    } else {
                      localStorage.removeItem("urlShieldHistory");
                    }
                    setScanHistory([]);
                    setHistoryHasMore(false);
                  } catch (error) {
                    window.alert(error.message || "Could not clear scan history.");
                  }
                }}
              >
                CLEAR HISTORY
              </button>
            )}
          </div>

          {scanHistory.length === 0 ? (
            <div className="history-empty">
              <TerminalIcon size={24} />
              <strong>NO SCAN RECORDS</strong>
              <span>Your completed scans will appear here.</span>
            </div>
          ) : (
            <div className="history-list">
              {scanHistory.map((item) => (
                <div className="history-record" key={item.id}>
                <button
                  className={`history-item ${
                    item.status === "PHISHING"
                      ? "history-danger"
                      : item.status === "SUSPICIOUS"
                        ? "history-warning"
                        : "history-safe"
                  }`}
                  onClick={() => openHistoryScan(item)}
                >
                  <span className="history-status-dot" />

                  <span className="history-url">
                    <strong>{item.url}</strong>
                    <small>{item.scannedAt}</small>
                  </span>

                  <span className="history-verdict">{item.status}</span>

                  <span className="history-probability">
                    {Number(item.phishingProbability).toFixed(2)}%
                  </span>

                  <span className="history-open">VIEW →</span>
                </button>
                <button
                  className="history-report-button"
                  onClick={() => downloadReportFor(item)}
                  type="button"
                >
                  PDF REPORT
                </button>
                </div>
              ))}
            </div>
          )}
          {historyHasMore && (
            <button
              className="history-load-more"
              disabled={historyLoadingMore}
              onClick={loadMoreHistory}
              type="button"
            >
              {historyLoadingMore ? "LOADING..." : "LOAD OLDER SCANS"}
            </button>
          )}
        </section>

        {/* ERROR */}

        {result?.type === "error" && (

          <section className="result-section">

            <div className="scanner-error">

              <div className="error-symbol">!</div>

              <div>

                <div className="error-title">SCAN FAILED</div>

                <p>{result.message}</p>

              </div>

            </div>

          </section>

        )}

        {/* PIPELINE */}

        <section className="pipeline-section">

          <div className="section-eyebrow">DETECTION PIPELINE</div>

          <h2>

            FROM URL

            <span> TO VERDICT.</span>

          </h2>

          <p className="pipeline-description">

            Every submitted URL passes through feature extraction and

            machine learning analysis before a risk classification is returned.

          </p>

          <div className="pipeline">

            <div className="pipeline-node">

              <div className="node-number">01</div>

              <div className="node-icon"><SearchIcon size={19} /></div>

              <strong>TARGET</strong>

              <span>URL INPUT</span>

            </div>

            <div className="pipeline-connection"><span /></div>

            <div className="pipeline-node">

              <div className="node-number">02</div>

              <div className="node-icon"><TerminalIcon size={19} /></div>

              <strong>EXTRACT</strong>

              <span>URL FEATURES</span>

            </div>

            <div className="pipeline-connection"><span /></div>

            <div className="pipeline-node">

              <div className="node-number">03</div>

              <div className="node-icon"><RadarIcon size={19} /></div>

              <strong>CLASSIFY</strong>

              <span>ML MODEL</span>

            </div>

            <div className="pipeline-connection"><span /></div>

            <div className="pipeline-node">

              <div className="node-number">04</div>

              <div className="node-icon"><ShieldIcon size={19} /></div>

              <strong>VERDICT</strong>

              <span>RISK LEVEL</span>

            </div>

          </div>

        </section>

        {/* THREAT LEVELS */}

        <section className="classification-section">

          <div className="classification-header">

            <div>

              <div className="section-eyebrow">THREAT LEVELS</div>

              <h2>

                KNOW THE

                <span> SIGNAL.</span>

              </h2>

            </div>

            <p>

              URL Shield maps model output into three user-facing risk levels.

            </p>

          </div>

          <div className="threat-levels">

            <div className="threat-level legitimate-level">

              <div className="level-marker">01</div>

              <div className="level-signal" />

              <div>

                <strong>LEGITIMATE</strong>

                <span>LOW RISK</span>

              </div>

            </div>

            <div className="threat-level suspicious-level">

              <div className="level-marker">02</div>

              <div className="level-signal" />

              <div>

                <strong>SUSPICIOUS</strong>

                <span>MEDIUM RISK</span>

              </div>

            </div>

            <div className="threat-level phishing-level">

              <div className="level-marker">03</div>

              <div className="level-signal" />

              <div>

                <strong>PHISHING</strong>

                <span>HIGH RISK</span>

              </div>

            </div>

          </div>

        </section>

          </>
        )}
      </main>

      {/* FOOTER */}

      <footer className="footer">

        <div className="footer-inner">

          <div className="footer-brand">

            <div className="footer-mark">

              <ShieldIcon size={16} />

            </div>

            <div>

              <strong>URL SHIELD</strong>

              <span>AI-ASSISTED PHISHING DETECTION</span>

            </div>

          </div>

          <div className="footer-system">

            <span className="footer-dot" />

            SYSTEM OPERATIONAL

            <span>//</span>

            BCA ML PROJECT

          </div>

        </div>

      </footer>

    </div>

  );

}

export default App;
