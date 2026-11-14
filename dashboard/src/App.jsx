import { useCallback, useEffect, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  LockKeyhole,
  Mail,
  ShieldCheck,
  UserRound,
  LoaderCircle,
} from 'lucide-react'
import './App.css'
import { LandingPage, DemoPage } from './LandingPage.jsx'
import Dashboard from './Dashboard.jsx'
import NetworkBackdrop from './NetworkBackdrop.jsx'

const AUTH_URL = '/api/v1/auth'
const TOKEN_KEY = 'trustwall_access_token'

function TrustWallLogo() {
  return (
    <div className="tw-brand" aria-label="TrustWall">
      <motion.div
        className="tw-mark"
        whileHover={{ scale: 1.055, rotate: -2 }}
        transition={{ type: 'spring', stiffness: 240, damping: 13 }}
      >
        <svg viewBox="0 0 180 130" role="img" aria-label="TrustWall shield and arrow">
          <defs>
            <linearGradient id="shieldStroke" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#8BEAFF" />
              <stop offset="48%" stopColor="#1677FF" />
              <stop offset="100%" stopColor="#123C83" />
            </linearGradient>
            <linearGradient id="shieldFill" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#193B5E" />
              <stop offset="100%" stopColor="#07182D" />
            </linearGradient>
            <linearGradient id="arrowFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#FFFFFF" />
              <stop offset="48%" stopColor="#70CFFF" />
              <stop offset="100%" stopColor="#1677FF" />
            </linearGradient>
            <filter id="logoGlow" x="-60%" y="-60%" width="220%" height="220%">
              <feGaussianBlur stdDeviation="5" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <clipPath id="shieldClip">
              <path d="M90 9 L143 27 V68 C143 96 122 113 90 126 C58 113 37 96 37 68 V27 Z" />
            </clipPath>
          </defs>

          <path
            d="M90 9 L143 27 V68 C143 96 122 113 90 126 C58 113 37 96 37 68 V27 Z"
            fill="url(#shieldFill)"
            stroke="url(#shieldStroke)"
            strokeWidth="4"
            strokeLinejoin="round"
            filter="url(#logoGlow)"
          />

          <g clipPath="url(#shieldClip)" opacity=".75">
            <path d="M40 44 H140 M40 64 H140 M40 84 H140 M40 104 H140"
              stroke="#47769E" strokeWidth="2" fill="none" />
            <path d="M67 27 V44 M113 44 V64 M76 64 V84 M119 84 V104 M63 84 V104"
              stroke="#47769E" strokeWidth="2" fill="none" />
            <path d="M40 27 L140 27" stroke="#82DFFF" strokeWidth="1" opacity=".5" />
          </g>

          <path
            d="M13 65 H145"
            stroke="#071426"
            strokeWidth="12"
            strokeLinecap="round"
          />
          <path
            className="tw-arrow-shaft"
            d="M13 62 H145"
            stroke="url(#arrowFill)"
            strokeWidth="6"
            strokeLinecap="round"
          />
          <path
            d="M132 47 L161 62 L132 77 L139 62 Z"
            fill="url(#arrowFill)"
            stroke="#BCEFFF"
            strokeWidth="1"
            strokeLinejoin="round"
          />
          <path
            d="M13 62 L2 49 L22 57 L30 62 L22 67 L2 75 Z"
            fill="url(#arrowFill)"
          />
          <path
            className="tw-arrow-light"
            d="M19 60 H139"
            stroke="#FFFFFF"
            strokeWidth="1.5"
            strokeLinecap="round"
          />
          <circle cx="90" cy="62" r="4" fill="#FFFFFF" filter="url(#logoGlow)" />
        </svg>
      </motion.div>

      <div className="tw-wordmark">
        <span>Trust</span><span>Wall</span>
      </div>
      <div className="tw-brand-caption">NETWORK SECURITY PLATFORM</div>
    </div>
  )
}

function LoginPage() {
  const [authView, setAuthView] = useState('login')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [resetCode, setResetCode] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [loading, setLoading] = useState(false)
  const [checkingSession, setCheckingSession] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [user, setUser] = useState(null)

  useEffect(() => {
    let active = true

    async function validateSession() {
      const token = sessionStorage.getItem(TOKEN_KEY)

      try {
        const response = await fetch(`${AUTH_URL}/me`, {
          credentials: 'same-origin',
          headers: token ? { Authorization: `Bearer ${token}` } : {},
        })
        const data = await response.json().catch(() => ({}))

        if (!response.ok) {
          sessionStorage.removeItem(TOKEN_KEY)
          if (active) {
            setNotice(response.status === 401
              ? 'Sesi login telah berakhir. Silakan masuk kembali.'
              : (data.detail || 'Sesi tidak dapat diverifikasi. Silakan masuk kembali.'))
          }
          return
        }

        if (active) setUser(data.user)
      } catch {
        sessionStorage.removeItem(TOKEN_KEY)
        if (active) setNotice('Sesi tidak dapat diverifikasi. Silakan masuk kembali.')
      } finally {
        if (active) setCheckingSession(false)
      }
    }

    validateSession()
    return () => { active = false }
  }, [])

  function changeAuthView(nextView) {
    setAuthView(nextView)
    setError('')
    setNotice('')
    setPassword('')
    setConfirmPassword('')
    setResetCode('')
    setShowPassword(false)
  }

  async function sendAuthRequest(endpoint, payload) {
    const response = await fetch(`${AUTH_URL}/${endpoint}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    })
    const data = await response.json().catch(() => ({}))

    if (!response.ok) {
      const detail = typeof data.detail === 'string'
        ? data.detail
        : 'Permintaan tidak dapat diproses.'
      throw new Error(detail)
    }
    return data
  }

  async function handleAuthSubmit(event) {
    event.preventDefault()
    setError('')
    setNotice('')
    setLoading(true)

    try {
      if (authView === 'login') {
        const data = await sendAuthRequest('login', {
          username: username.trim(),
          password,
        })

        if (!data.user) {
          throw new Error('Respons autentikasi tidak lengkap.')
        }

        if (data.access_token) {
          sessionStorage.setItem(TOKEN_KEY, data.access_token)
        } else {
          sessionStorage.removeItem(TOKEN_KEY)
        }
        setUser(data.user)
        setPassword('')
      } else if (authView === 'register') {
        if (password !== confirmPassword) {
          throw new Error('Konfirmasi password tidak cocok.')
        }

        const data = await sendAuthRequest('register', {
          username: username.trim(),
          email: email.trim().toLowerCase(),
          password,
          password_confirmation: confirmPassword,
        })

        setPassword('')
        setConfirmPassword('')
        changeAuthView('login')
        setNotice(data.message || 'Akun berhasil dibuat. Silakan masuk.')
      } else if (authView === 'forgot') {
        await sendAuthRequest('password-reset/request', {
          email: email.trim().toLowerCase(),
        })
        setEmail((value) => value.trim().toLowerCase())
        setResetCode('')
        changeAuthView('reset')
        setNotice('Jika email terdaftar, kode verifikasi sudah dikirim. Periksa kotak masuk dan folder spam.')
      } else if (authView === 'reset') {
        if (password !== confirmPassword) {
          throw new Error('Konfirmasi password tidak cocok.')
        }

        const data = await sendAuthRequest('password-reset/confirm', {
          email: email.trim().toLowerCase(),
          code: resetCode.trim(),
          password,
          password_confirmation: confirmPassword,
        })

        setUsername(email.trim().toLowerCase())
        setPassword('')
        setConfirmPassword('')
        setResetCode('')
        changeAuthView('login')
        setNotice(data.message || 'Password berhasil diubah. Silakan masuk kembali.')
      }
    } catch (requestError) {
      setError(
        requestError instanceof TypeError
          ? 'Server tidak dapat dihubungi. Periksa koneksi backend TrustWall.'
          : requestError.message
      )
    } finally {
      setLoading(false)
    }
  }

  const handleLogout = useCallback(async (sessionMessage = '') => {
    const token = sessionStorage.getItem(TOKEN_KEY)

    try {
      await fetch(`${AUTH_URL}/logout`, {
        method: 'POST',
        credentials: 'same-origin',
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      })
    } finally {
      sessionStorage.removeItem(TOKEN_KEY)
      setUser(null)
      setUsername('')
      setPassword('')
      setConfirmPassword('')
      setError('')
      setNotice(sessionMessage)
      setAuthView('login')
    }
  }, [])

  if (user) return <Dashboard user={user} onLogout={handleLogout} />

  const pageCopy = {
    login: {
      title: <>Welcome <span>Back.</span></>,
      description: 'Masuk menggunakan akun TrustWall Anda.',
      cardTitle: 'Account Authentication',
      cardDescription: 'Verifikasi identitas Anda',
      submit: 'Masuk ke TrustWall',
      loading: 'Memverifikasi...',
    },
    register: {
      title: <>Buat <span>Akun.</span></>,
      description: 'Daftarkan akun untuk mulai menggunakan TrustWall.',
      cardTitle: 'Create Account',
      cardDescription: 'Lengkapi data akun Anda',
      submit: 'Buat akun TrustWall',
      loading: 'Menyimpan akun...',
    },
    forgot: {
      title: <>Lupa <span>Password?</span></>,
      description: 'Masukkan Gmail yang terhubung dengan akun Anda.',
      cardTitle: 'Password Recovery',
      cardDescription: 'Minta kode pemulihan melalui email',
      submit: 'Kirim kode verifikasi',
      loading: 'Mengirim kode...',
    },
    reset: {
      title: <>Verifikasi <span>Email.</span></>,
      description: 'Masukkan kode yang dikirim ke alamat email Anda.',
      cardTitle: 'Reset Password',
      cardDescription: 'Kode berlaku selama 10 menit',
      submit: 'Simpan password baru',
      loading: 'Memperbarui password...',
    },
  }[authView]

  return (
    <main className="tw-page">
      <NetworkBackdrop />

      <div className="tw-topline">
        <span className="tw-system-indicator">
          <span className="tw-status-dot" />
          TRUSTWALL SYSTEM
        </span>
        <span className="tw-version">SECURE ENVIRONMENT / 2026</span>
      </div>

      <div className="tw-content">
        <motion.div
          className="tw-login-container"
          initial={{ opacity: 0, y: 25, scale: .98 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          transition={{ duration: .75, ease: [0.22, 1, 0.36, 1] }}
        >
          <TrustWallLogo />

          <div className="tw-intro">
            <div className="tw-access-label">
              <span />
              SECURE ACCESS PORTAL
              <span />
            </div>
            <h1>{pageCopy.title}</h1>
            <p>{pageCopy.description}</p>
          </div>

          <section className="tw-card">
            <div className="tw-card-heading">
              <div className="tw-card-icon">
                <LockKeyhole size={20} />
              </div>
              <div>
                <strong>{pageCopy.cardTitle}</strong>
                <span>{pageCopy.cardDescription}</span>
              </div>
              <ShieldCheck className="tw-card-shield" size={21} />
            </div>

            <div className="tw-divider" />

            <AnimatePresence mode="wait">
              {checkingSession ? (
                <motion.div
                  key="checking"
                  className="tw-state"
                  initial={{ opacity: 0 }}
                  animate={{ opacity: 1 }}
                  exit={{ opacity: 0 }}
                >
                  <LoaderCircle className="tw-spinner" size={27} />
                  <span>Memeriksa sesi autentikasi...</span>
                </motion.div>
              ) : (
                <motion.form
                  key={authView}
                  onSubmit={handleAuthSubmit}
                  initial={{ opacity: 0, y: 12 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0 }}
                >
                  {authView === 'login' && (
                    <>
                      <div className="tw-field">
                        <label htmlFor="tw-username">USERNAME / EMAIL</label>
                        <div className="tw-input">
                          <UserRound size={18} />
                          <input
                            id="tw-username"
                            type="text"
                            placeholder="Masukkan username atau email"
                            value={username}
                            onChange={(event) => setUsername(event.target.value)}
                            autoComplete="username"
                            minLength={3}
                            maxLength={254}
                            required
                          />
                        </div>
                      </div>

                      <div className="tw-field">
                        <label htmlFor="tw-password">PASSWORD</label>
                        <div className="tw-input">
                          <LockKeyhole size={18} />
                          <input
                            id="tw-password"
                            type={showPassword ? 'text' : 'password'}
                            placeholder="Masukkan password"
                            value={password}
                            onChange={(event) => setPassword(event.target.value)}
                            autoComplete="current-password"
                            maxLength={256}
                            required
                          />
                          <button
                            type="button"
                            className="tw-eye"
                            onClick={() => setShowPassword((value) => !value)}
                            aria-label={showPassword ? 'Sembunyikan password' : 'Tampilkan password'}
                          >
                            {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                          </button>
                        </div>
                      </div>

                      <div className="tw-auth-links tw-auth-links-between">
                        <button type="button" onClick={() => changeAuthView('forgot')}>
                          Lupa password?
                        </button>
                        <button type="button" onClick={() => changeAuthView('register')}>
                          Buat akun baru
                        </button>
                      </div>
                    </>
                  )}

                  {authView === 'register' && (
                    <>
                      <div className="tw-field">
                        <label htmlFor="tw-register-username">USERNAME</label>
                        <div className="tw-input">
                          <UserRound size={18} />
                          <input
                            id="tw-register-username"
                            type="text"
                            placeholder="Buat username"
                            value={username}
                            onChange={(event) => setUsername(event.target.value)}
                            autoComplete="username"
                            minLength={3}
                            maxLength={64}
                            pattern="[A-Za-z0-9_]+"
                            title="Gunakan huruf, angka, dan underscore."
                            required
                          />
                        </div>
                      </div>
                      <div className="tw-field">
                        <label htmlFor="tw-register-email">ALAMAT GMAIL</label>
                        <div className="tw-input">
                          <Mail size={18} />
                          <input
                            id="tw-register-email"
                            type="email"
                            placeholder="nama@gmail.com"
                            value={email}
                            onChange={(event) => setEmail(event.target.value)}
                            autoComplete="email"
                            maxLength={254}
                            required
                          />
                        </div>
                      </div>
                      <div className="tw-field">
                        <label htmlFor="tw-register-password">PASSWORD</label>
                        <div className="tw-input">
                          <LockKeyhole size={18} />
                          <input
                            id="tw-register-password"
                            type="password"
                            placeholder="Minimal 12 karakter"
                            value={password}
                            onChange={(event) => setPassword(event.target.value)}
                            autoComplete="new-password"
                            minLength={12}
                            maxLength={256}
                            required
                          />
                        </div>
                      </div>
                      <div className="tw-field">
                        <label htmlFor="tw-register-confirm">KONFIRMASI PASSWORD</label>
                        <div className="tw-input">
                          <LockKeyhole size={18} />
                          <input
                            id="tw-register-confirm"
                            type="password"
                            placeholder="Ulangi password"
                            value={confirmPassword}
                            onChange={(event) => setConfirmPassword(event.target.value)}
                            autoComplete="new-password"
                            minLength={12}
                            maxLength={256}
                            required
                          />
                        </div>
                      </div>
                      <p className="tw-form-hint">Akun baru mendapat akses pengguna biasa. Hak akses IT Security dikelola administrator.</p>
                      <div className="tw-auth-links">
                        <span>Sudah punya akun?</span>
                        <button type="button" onClick={() => changeAuthView('login')}>Masuk</button>
                      </div>
                    </>
                  )}

                  {authView === 'forgot' && (
                    <>
                      <div className="tw-field">
                        <label htmlFor="tw-forgot-email">EMAIL TERDAFTAR</label>
                        <div className="tw-input">
                          <Mail size={18} />
                          <input
                            id="tw-forgot-email"
                            type="email"
                            placeholder="nama@gmail.com"
                            value={email}
                            onChange={(event) => setEmail(event.target.value)}
                            autoComplete="email"
                            maxLength={254}
                            required
                          />
                        </div>
                      </div>
                      <p className="tw-form-hint">Kami akan mengirim kode verifikasi jika email terdaftar di TrustWall.</p>
                      <div className="tw-auth-links">
                        <button type="button" onClick={() => changeAuthView('login')}>Kembali ke login</button>
                      </div>
                    </>
                  )}

                  {authView === 'reset' && (
                    <>
                      <div className="tw-field">
                        <label htmlFor="tw-reset-email">EMAIL AKUN</label>
                        <div className="tw-input">
                          <Mail size={18} />
                          <input
                            id="tw-reset-email"
                            type="email"
                            value={email}
                            onChange={(event) => setEmail(event.target.value)}
                            autoComplete="email"
                            maxLength={254}
                            required
                          />
                        </div>
                      </div>
                      <div className="tw-field">
                        <label htmlFor="tw-reset-code">KODE VERIFIKASI</label>
                        <div className="tw-input">
                          <ShieldCheck size={18} />
                          <input
                            id="tw-reset-code"
                            type="text"
                            inputMode="numeric"
                            placeholder="Masukkan 6 digit kode"
                            value={resetCode}
                            onChange={(event) => setResetCode(event.target.value.replace(/\D/g, '').slice(0, 6))}
                            pattern="[0-9]{6}"
                            minLength={6}
                            maxLength={6}
                            autoComplete="one-time-code"
                            required
                          />
                        </div>
                      </div>
                      <div className="tw-field">
                        <label htmlFor="tw-new-password">PASSWORD BARU</label>
                        <div className="tw-input">
                          <LockKeyhole size={18} />
                          <input
                            id="tw-new-password"
                            type="password"
                            placeholder="Minimal 12 karakter"
                            value={password}
                            onChange={(event) => setPassword(event.target.value)}
                            minLength={12}
                            maxLength={256}
                            autoComplete="new-password"
                            required
                          />
                        </div>
                      </div>
                      <div className="tw-field">
                        <label htmlFor="tw-new-password-confirm">KONFIRMASI PASSWORD</label>
                        <div className="tw-input">
                          <LockKeyhole size={18} />
                          <input
                            id="tw-new-password-confirm"
                            type="password"
                            placeholder="Ulangi password baru"
                            value={confirmPassword}
                            onChange={(event) => setConfirmPassword(event.target.value)}
                            minLength={12}
                            maxLength={256}
                            autoComplete="new-password"
                            required
                          />
                        </div>
                      </div>
                      <div className="tw-auth-links">
                        <button type="button" onClick={() => changeAuthView('forgot')}>Minta kode baru</button>
                        <button type="button" onClick={() => changeAuthView('login')}>Kembali ke login</button>
                      </div>
                    </>
                  )}

                  <AnimatePresence>
                    {error && (
                      <motion.div
                        className="tw-error"
                        role="alert"
                        initial={{ opacity: 0, height: 0 }}
                        animate={{ opacity: 1, height: 'auto' }}
                        exit={{ opacity: 0, height: 0 }}
                      >
                        <AlertCircle size={17} />
                        <span>{error}</span>
                      </motion.div>
                    )}
                    {notice && (
                      <motion.div
                        className="tw-notice"
                        role="status"
                        initial={{ opacity: 0, height: 0 }}
                        animate={{ opacity: 1, height: 'auto' }}
                        exit={{ opacity: 0, height: 0 }}
                      >
                        <CheckCircle2 size={17} />
                        <span>{notice}</span>
                      </motion.div>
                    )}
                  </AnimatePresence>

                  <motion.button
                    type="submit"
                    className="tw-submit"
                    disabled={loading}
                    whileHover={!loading ? { y: -2 } : {}}
                    whileTap={!loading ? { scale: .985 } : {}}
                  >
                    <span>{loading ? pageCopy.loading : pageCopy.submit}</span>
                    {loading
                      ? <LoaderCircle className="tw-spinner" size={19} />
                      : <ArrowRight size={19} />}
                  </motion.button>
                </motion.form>
              )}
            </AnimatePresence>

            <div className="tw-card-footer">
              <ShieldCheck size={15} />
              <span>Protected by TrustWall Authentication</span>
            </div>
          </section>

          <div className="tw-bottom-note">
            <span>NETWORK VISIBILITY</span>
            <i />
            <span>THREAT MONITORING</span>
            <i />
            <span>SECURE ACCESS</span>
          </div>
        </motion.div>
      </div>

      <footer className="tw-footer">
        <span>© 2026 TRUSTWALL</span>
        <span>AI-POWERED NETWORK SECURITY PLATFORM</span>
      </footer>
    </main>
  )
}

function App() {
  const [page, setPage] = useState(() => {
    if (window.location.hash === '#login') return 'login'
    if (window.location.hash === '#demo') return 'demo'
    return 'home'
  })

  useEffect(() => {
    const handleNavigation = () => {
      if (window.location.hash === '#login') {
        setPage('login')
      } else if (window.location.hash === '#demo') {
        setPage('demo')
      } else {
        setPage('home')
      }
    }

    window.addEventListener('hashchange', handleNavigation)
    return () => window.removeEventListener('hashchange', handleNavigation)
  }, [])

  if (page === 'login') return <LoginPage />
  if (page === 'demo') return <DemoPage />

  return <LandingPage />
}

export default App
