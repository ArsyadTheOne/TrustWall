import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  BrainCircuit,
  ChevronLeft,
  ChevronRight,
  Clock3,
  ClipboardList,
  Cpu,
  Database,
  HardDrive,
  MemoryStick,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Network,
  Radar,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  UserCog,
  UserPlus,
} from 'lucide-react'
import './Dashboard.css'
import NetworkBackdrop from './NetworkBackdrop.jsx'
import './SecurityModules.css'
import {
  AICommanderPage, AIThreatAnalysisPage, AlertManagementPage, IncidentInvestigationPage,
  NetworkTopologyPage, ThreatSummaryPage, TopSourceIPsPage, TrafficMonitoringPage,
} from './SecurityModules.jsx'

const TOKEN_KEY = 'trustwall_access_token'

const NAV_ITEMS = [
  { id: 'overview', label: 'Ringkasan', icon: LayoutDashboard },
  { id: 'traffic', label: 'Traffic monitoring', icon: Activity },
  { id: 'events', label: 'Network events', icon: FileSearch },
  { id: 'topology', label: 'Network topology', icon: Network },
  { id: 'threats', label: 'Threat summary', icon: ShieldAlert, securityOnly: true },
  { id: 'top-ips', label: 'Top source IPs', icon: Radar, securityOnly: true },
  { id: 'investigation', label: 'Incident investigation', icon: FileSearch, securityOnly: true },
  { id: 'ai-commander', label: 'AI Commander', icon: ShieldCheck, securityOnly: true },
  { id: 'ai-analysis', label: 'AI threat analysis', icon: BrainCircuit, securityOnly: true },
  { id: 'alerts', label: 'Alert management', icon: Bell, securityOnly: true },
  { id: 'sensors', label: 'Sensors', icon: Wifi },
  { id: 'system', label: 'System health', icon: Server },
  { id: 'users', label: 'Manajemen pengguna', icon: UserCog, adminOnly: true },
  { id: 'audit', label: 'Audit trail', icon: ClipboardList, adminOnly: true },
  { id: 'retention', label: 'Data retention', icon: Database, adminOnly: true },
]

async function apiRequest(path, options = {}) {
  const token = sessionStorage.getItem(TOKEN_KEY)
  const headers = {
    ...(token ? { Authorization: 'Bearer ' + token } : {}),
    ...(options.body ? { 'Content-Type': 'application/json' } : {}),
    ...(options.headers || {}),
  }
  const response = await fetch('/api/v1' + path, {
    ...options,
    credentials: 'same-origin',
    headers,
    body: options.body ? JSON.stringify(options.body) : options.body,
  })
  const payload = await response.json().catch(() => ({}))

  if (!response.ok) {
    const error = new Error(payload.detail || 'TrustWall API tidak dapat memproses permintaan.')
    error.status = response.status
    throw error
  }
  return payload
}

function apiGet(path) {
  return apiRequest(path)
}


function number(value) {
  return new Intl.NumberFormat('id-ID').format(Number(value) || 0)
}

function formatBytes(value) {
  const bytes = Number(value)
  if (!Number.isFinite(bytes) || bytes < 0) return '—'
  if (bytes < 1024) return bytes + ' B'
  const units = ['KB', 'MB', 'GB', 'TB']
  let size = bytes / 1024
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  return size.toFixed(size >= 100 ? 0 : 1) + ' ' + units[index]
}

function dateTime(value) {
  if (!value) return 'Belum tersedia'
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return 'Format waktu tidak valid'
  return new Intl.DateTimeFormat('id-ID', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(parsed)
}

function shortTime(value) {
  if (!value) return '—'
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return '—'
  return new Intl.DateTimeFormat('id-ID', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  }).format(parsed)
}

function eventName(value) {
  if (!value) return 'Unknown'
  return String(value).replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase())
}

function sourceName(value) {
  return value === 'SAMPLE' ? 'Sample' : value === 'LIVE' ? 'Live' : 'Unknown'
}

function sensorKind(sensor) {
  return Number(sensor?.live_events) > 0 ? 'live' : 'sample'
}

function sensorStatusClass(sensor) {
  if (sensorKind(sensor) === 'sample') return 'sample'
  if (sensor.status === 'online') return 'online'
  if (sensor.status === 'offline') return 'offline'
  return 'unknown'
}

function sensorStatusLabel(sensor) {
  if (sensorKind(sensor) === 'sample') return 'Sample'
  if (sensor.status === 'online') return 'Online'
  if (sensor.status === 'offline') return 'Offline'
  return 'Unknown'
}

function sensorLastSeen(sensor) {
  if (sensorKind(sensor) === 'live') {
    return sensor.last_live_seen || sensor.last_seen
  }
  return sensor.last_sample_seen || sensor.last_seen
}

function BrandMark() {
  return (
    <div className="dash-brand-mark" aria-hidden="true">
      <svg viewBox="0 0 38 42" fill="none">
        <path d="M19 2.5 34 8v11.2c0 9.4-5.5 15.6-15 20.3C9.5 34.8 4 28.6 4 19.2V8L19 2.5Z" />
        <path d="M7 18.5h19.5m-6-6 6 6-6 6" />
      </svg>
    </div>
  )
}

function EmptyState({ title, description }) {
  return (
    <div className="dash-empty">
      <FileSearch size={25} strokeWidth={1.6} />
      <strong>{title}</strong>
      <p>{description}</p>
    </div>
  )
}

function EventTable({ items = [] }) {
  if (!items.length) {
    return (
      <EmptyState
        title="Belum ada event"
        description="Event yang diterima sensor akan muncul di bagian ini."
      />
    )
  }

  return (
    <div className="dash-table-wrap">
      <table className="dash-table">
        <thead>
          <tr>
            <th>Waktu diterima</th>
            <th>Jenis event</th>
            <th>Sumber</th>
            <th>Network flow</th>
            <th>Sensor</th>
          </tr>
        </thead>
        <tbody>
          {items.map((item) => (
            <tr key={item.event_id}>
              <td className="dash-time-cell">{shortTime(item.received_at)}</td>
              <td><span className="dash-event-type">{eventName(item.event_type)}</span></td>
              <td>
                <span className={'dash-source ' + (item.source_type === 'SAMPLE' ? 'sample' : 'live')}>
                  {sourceName(item.source_type)}
                </span>
              </td>
              <td>
                <span className="dash-flow">
                  {item.src_ip || '—'}<span>→</span>{item.dest_ip || '—'}
                </span>
                <small className="dash-flow-meta">
                  {item.proto || 'Protocol unknown'}
                  {item.dest_port ? ':' + item.dest_port : ''}
                </small>
              </td>
              <td className="dash-sensor-id">{item.sensor_id || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function UserManagementPage({ currentUser }) {
  const [users, setUsers] = useState([])
  const [loadingUsers, setLoadingUsers] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [form, setForm] = useState({
    username: '',
    email: '',
    password: '',
    role: 'viewer',
  })

  const loadUsers = useCallback(async () => {
    setLoadingUsers(true)
    setError('')
    try {
      const result = await apiGet('/auth/users')
      setUsers(result.items || [])
    } catch (loadError) {
      setError(loadError.message || 'Daftar pengguna tidak dapat dimuat.')
    } finally {
      setLoadingUsers(false)
    }
  }, [])

  useEffect(() => {
    const timer = window.setTimeout(() => loadUsers(), 0)
    return () => window.clearTimeout(timer)
  }, [loadUsers])

  async function createUser(event) {
    event.preventDefault()
    setSaving(true)
    setError('')
    setNotice('')
    try {
      await apiRequest('/auth/users', { method: 'POST', body: form })
      setForm({ username: '', email: '', password: '', role: 'viewer' })
      setNotice('Akun berhasil dibuat.')
      await loadUsers()
    } catch (createError) {
      setError(createError.message || 'Akun tidak dapat dibuat.')
    } finally {
      setSaving(false)
    }
  }

  async function updateUser(userId, updates) {
    setError('')
    setNotice('')
    try {
      await apiRequest('/auth/users/' + userId, { method: 'PATCH', body: updates })
      setNotice('Hak akses pengguna berhasil diperbarui. Pengguna perlu login kembali.')
      await loadUsers()
    } catch (updateError) {
      setError(updateError.message || 'Perubahan pengguna gagal disimpan.')
    }
  }

  return (
    <div className="dash-admin-page">
      <section className="dash-section dash-admin-create">
        <div className="dash-section-heading">
          <div>
            <h2>Buat akun baru</h2>
            <p>Admin dapat membuat akun Viewer, IT Security, atau Admin lainnya.</p>
          </div>
          <UserPlus size={20} />
        </div>
        <form className="dash-admin-form" onSubmit={createUser}>
          <label>Username
            <input required minLength={3} maxLength={64} pattern="[A-Za-z0-9_]+" value={form.username}
              onChange={(event) => setForm({ ...form, username: event.target.value })} placeholder="contoh: analis01" />
          </label>
          <label>Email
            <input required type="email" maxLength={254} value={form.email}
              onChange={(event) => setForm({ ...form, email: event.target.value })} placeholder="nama@email.com" />
          </label>
          <label>Password sementara
            <input required type="password" minLength={12} maxLength={256} value={form.password}
              onChange={(event) => setForm({ ...form, password: event.target.value })} placeholder="Minimal 12 karakter" />
          </label>
          <label>Hak akses
            <select value={form.role} onChange={(event) => setForm({ ...form, role: event.target.value })}>
              <option value="viewer">Demo Viewer</option>
              <option value="security">IT Security</option>
              <option value="admin">Admin</option>
            </select>
          </label>
          <button className="dash-admin-submit" type="submit" disabled={saving}>
            {saving ? 'Menyimpan...' : 'Buat akun'}
          </button>
        </form>
      </section>

      {error && <div className="dash-error" role="alert">{error}</div>}
      {notice && <div className="dash-admin-notice" role="status">{notice}</div>}

      <section className="dash-section dash-admin-users">
        <div className="dash-section-heading">
          <div>
            <h2>Daftar pengguna</h2>
            <p>{users.length} akun terdaftar. Perubahan hak akses akan mengakhiri sesi aktif akun terkait.</p>
          </div>
          <button className="dash-refresh" onClick={loadUsers} disabled={loadingUsers}>
            <RefreshCw size={15} className={loadingUsers ? 'spinning' : ''} /> Perbarui
          </button>
        </div>
        {loadingUsers ? <div className="dash-loading"><span className="dash-loader" /><p>Memuat akun...</p></div> : (
          <div className="dash-table-wrap">
            <table className="dash-table">
              <thead><tr><th>Pengguna</th><th>Email</th><th>Role</th><th>Status</th><th>Terdaftar</th></tr></thead>
              <tbody>
                {users.map((account) => {
                  const isSelf = account.id === currentUser?.id
                  return (
                    <tr key={account.id}>
                      <td><strong>{account.username}</strong>{isSelf && <small className="dash-admin-self">Akun Anda</small>}</td>
                      <td>{account.email || 'Belum ada email'}</td>
                      <td>
                        <select aria-label={'Role ' + account.username} value={account.role} disabled={isSelf}
                          onChange={(event) => updateUser(account.id, { role: event.target.value })}>
                          <option value="viewer">Demo Viewer</option>
                          <option value="security">IT Security</option>
                          <option value="admin">Admin</option>
                        </select>
                      </td>
                      <td>
                        <button className={'dash-admin-status ' + (account.is_active ? 'active' : 'inactive')}
                          disabled={isSelf}
                          onClick={() => updateUser(account.id, { is_active: !account.is_active })}>
                          {account.is_active ? 'Aktif' : 'Nonaktif'}
                        </button>
                      </td>
                      <td>{shortTime(account.created_at)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
      <p className="dash-admin-footnote"><ShieldCheck size={15} /> Pendaftaran publik hanya dapat membuat akun Demo Viewer. Hak akses khusus hanya dapat diberikan oleh Admin.</p>
    </div>
  )
}

function AuditLogPage() {
  const [items, setItems] = useState([])
  const [loadingLogs, setLoadingLogs] = useState(true)
  const [error, setError] = useState('')
  const [offset, setOffset] = useState(0)
  const [total, setTotal] = useState(0)
  const limit = 25

  const loadLogs = useCallback(async () => {
    setLoadingLogs(true)
    setError('')
    try {
      const result = await apiGet('/admin/audit-logs?limit=' + limit + '&offset=' + offset)
      setItems(result.items || [])
      setTotal(result.pagination?.total || 0)
    } catch (loadError) {
      setError(loadError.message || 'Audit trail tidak dapat dimuat.')
    } finally {
      setLoadingLogs(false)
    }
  }, [offset])

  useEffect(() => {
    const timer = window.setTimeout(() => loadLogs(), 0)
    return () => window.clearTimeout(timer)
  }, [loadLogs])

  return (
    <div className="dash-admin-page">
      <section className="dash-section dash-ops-section">
        <div className="dash-section-heading">
          <div>
            <h2>Riwayat aktivitas administrator</h2>
            <p>Catatan autentikasi, pengelolaan akun, dan perubahan penanganan alert.</p>
          </div>
          <button className="dash-refresh" onClick={loadLogs} disabled={loadingLogs}>
            <RefreshCw size={15} className={loadingLogs ? 'spinning' : ''} /> Perbarui
          </button>
        </div>
        {error && <div className="dash-error" role="alert">{error}</div>}
        {loadingLogs ? <div className="dash-loading"><span className="dash-loader" /><p>Memuat audit trail...</p></div> : (
          <div className="dash-table-wrap">
            <table className="dash-table dash-audit-table">
              <thead><tr><th>Waktu</th><th>Pelaku</th><th>Tindakan</th><th>Objek</th><th>Detail</th></tr></thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td className="dash-time-cell">{dateTime(item.created_at)}</td>
                    <td>{item.actor_username || 'System / unknown'}</td>
                    <td><code>{item.action}</code></td>
                    <td>{item.resource_type}{item.resource_id ? <small className="dash-audit-sub">{item.resource_id}</small> : null}</td>
                    <td><span className="dash-audit-details">{JSON.stringify(item.details || {})}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!items.length && <EmptyState title="Belum ada aktivitas" description="Aktivitas yang tercatat akan muncul di sini." />}
          </div>
        )}
        <div className="dash-pagination">
          <span>{number(total)} catatan audit</span>
          <div>
            <button disabled={offset === 0 || loadingLogs} onClick={() => setOffset((value) => Math.max(0, value - limit))} aria-label="Halaman audit sebelumnya"><ChevronLeft size={16} /></button>
            <button disabled={offset + limit >= total || loadingLogs} onClick={() => setOffset((value) => value + limit)} aria-label="Halaman audit berikutnya"><ChevronRight size={16} /></button>
          </div>
        </div>
      </section>
      <p className="dash-admin-footnote"><ShieldCheck size={15} /> Catatan audit tidak menyimpan password, token akses, atau alamat IP dalam bentuk asli.</p>
    </div>
  )
}

function RetentionPreviewPage() {
  const [days, setDays] = useState('365')
  const [report, setReport] = useState(null)
  const [loadingReport, setLoadingReport] = useState(true)
  const [error, setError] = useState('')

  const loadReport = useCallback(async () => {
    setLoadingReport(true)
    setError('')
    try {
      const result = await apiGet('/admin/maintenance/retention/preview?days=' + encodeURIComponent(days))
      setReport(result)
    } catch (loadError) {
      setError(loadError.message || 'Laporan retensi tidak dapat dimuat.')
    } finally {
      setLoadingReport(false)
    }
  }, [days])

  useEffect(() => {
    const timer = window.setTimeout(() => loadReport(), 0)
    return () => window.clearTimeout(timer)
  }, [loadReport])

  return (
    <div className="dash-admin-page">
      <section className="dash-section dash-ops-section">
        <div className="dash-section-heading">
          <div>
            <h2>Simulasi retensi event</h2>
            <p>Hitung event yang melewati masa simpan tanpa menghapus atau mengubah data.</p>
          </div>
          <Database size={20} />
        </div>
        <div className="dash-retention-controls">
          <label htmlFor="retention-days">Masa simpan</label>
          <select id="retention-days" value={days} onChange={(event) => setDays(event.target.value)}>
            <option value="30">30 hari</option>
            <option value="90">90 hari</option>
            <option value="180">180 hari</option>
            <option value="365">365 hari</option>
            <option value="730">2 tahun</option>
            <option value="1095">3 tahun</option>
          </select>
          <button className="dash-refresh" onClick={loadReport} disabled={loadingReport}>
            <RefreshCw size={15} className={loadingReport ? 'spinning' : ''} /> Hitung ulang
          </button>
        </div>
        <div className="dash-retention-safety"><ShieldCheck size={17} /><span><strong>Dry-run saja.</strong> Tidak ada event, batch, atau workflow yang dihapus.</span></div>
        {error && <div className="dash-error" role="alert">{error}</div>}
        {loadingReport ? <div className="dash-loading"><span className="dash-loader" /><p>Menghitung kandidat retensi...</p></div> : report && (
          <>
            <div className="dash-system-metrics dash-retention-metrics">
              <Metric label="Kandidat event" value={report.candidate_event_count} note="Melewati masa simpan" />
              <Metric label="Workflow terkait" value={report.candidate_workflow_count} note="Catatan triase" />
              <Metric label="Batch utuh" value={report.eligible_batch_count} note="Tidak memiliki event lebih baru" />
            </div>
            <p className="dash-retention-cutoff">Batas waktu UTC: {dateTime(report.cutoff_utc)}</p>
            <div className="dash-table-wrap">
              <table className="dash-table">
                <thead><tr><th>Sumber</th><th>Jenis event</th><th>Jumlah</th><th>Event tertua</th><th>Event terbaru</th></tr></thead>
                <tbody>
                  {(report.breakdown || []).map((row) => (
                    <tr key={row.source_type + '-' + row.event_type}>
                      <td>{row.source_type}</td><td>{eventName(row.event_type)}</td><td>{number(row.total)}</td>
                      <td className="dash-time-cell">{dateTime(row.oldest_event)}</td><td className="dash-time-cell">{dateTime(row.newest_event)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {!report.breakdown?.length && <EmptyState title="Tidak ada event melewati masa simpan" description="Belum ada kandidat untuk periode yang dipilih." />}
            </div>
          </>
        )}
      </section>
      <p className="dash-admin-footnote"><ShieldCheck size={15} /> Penghapusan data LIVE belum diaktifkan. Kebijakan retensi harus disetujui sebelum ada tindakan permanen.</p>
    </div>
  )
}

function SensorMonitoringSummary({ items = [], health, isSecurity }) {
  const liveSensors = items.filter((sensor) => Number(sensor.live_events) > 0)
  const sampleSensors = items.filter((sensor) => Number(sensor.live_events) <= 0 && Number(sensor.sample_events) > 0)
  const onlineSensors = liveSensors.filter((sensor) => sensor.status === 'online').length

  const system = health?.system
  const collectorService = system?.services?.collector?.status
  const checkpointStatus = system?.collector?.status
  const suricataService = system?.services?.suricata?.status
  const pipelineHealthy = collectorService === 'active'
    && checkpointStatus === 'healthy'
    && suricataService === 'active'
  const healthTone = !system ? 'unknown' : pipelineHealthy ? 'healthy' : 'warning'
  const healthLabel = !system ? 'Tidak tersedia' : pipelineHealthy ? 'Sehat' : 'Perlu pemeriksaan'

  const serviceLabel = (status) => {
    if (status === 'active') return 'Aktif'
    if (status === 'inactive' || status === 'failed') return 'Tidak aktif'
    return 'Tidak diketahui'
  }
  const checkpointLabel = (status) => {
    if (status === 'healthy') return 'Sinkron'
    if (status === 'degraded') return 'Perlu pemeriksaan'
    if (status === 'unavailable') return 'Tidak tersedia'
    return 'Tidak diketahui'
  }

  return (
    <div className="dash-sensor-monitor">
      <div className="dash-sensor-summary-grid">
        <article className="dash-sensor-summary-card live">
          <div><span>Sensor LIVE</span><Wifi size={16} /></div>
          <strong>{number(liveSensors.length)}</strong>
          <small>{number(onlineSensors)} online · {number(liveSensors.length - onlineSensors)} offline</small>
        </article>
        <article className="dash-sensor-summary-card sample">
          <div><span>Sensor SAMPLE / Demo</span><Database size={16} /></div>
          <strong>{number(sampleSensors.length)}</strong>
          <small>Data simulasi, bukan koneksi sensor aktif</small>
        </article>
        {isSecurity && (
          <article className="dash-sensor-summary-card health">
            <div className="dash-sensor-card-head">
              <span>Collector pipeline</span>
              <b className={'dash-sensor-health-badge ' + healthTone}>{healthLabel}</b>
            </div>
            <div className="dash-sensor-health-lines">
              <div><span>Collector service</span><strong>{serviceLabel(collectorService)}</strong></div>
              <div><span>EVE checkpoint</span><strong>{checkpointLabel(checkpointStatus)}</strong></div>
              <div><span>Suricata engine</span><strong>{serviceLabel(suricataService)}</strong></div>
            </div>
          </article>
        )}
      </div>
      <div className="dash-sensor-explainer">
        <ShieldCheck size={16} />
        <span><strong>Aturan status:</strong> sensor LIVE dinilai online jika event LIVE diterima dalam 90 detik terakhir. Sensor SAMPLE adalah data simulasi dan tidak dihitung sebagai sensor offline.</span>
      </div>
    </div>
  )
}

function SensorTable({
  items = [],
  emptyTitle = 'Belum ada sensor terdeteksi',
  emptyDescription = 'Sensor akan tercatat setelah mengirimkan event pertama ke Backend.',
}) {
  if (!items.length) {
    return <EmptyState title={emptyTitle} description={emptyDescription} />
  }

  return (
    <div className="dash-table-wrap">
      <table className="dash-table">
        <thead>
          <tr>
            <th>Sensor ID</th>
            <th>Status</th>
            <th>Total event</th>
            <th>Live</th>
            <th>Sample</th>
            <th>Terakhir terlihat</th>
          </tr>
        </thead>
        <tbody>
          {items.map((sensor) => (
            <tr key={sensor.sensor_id}>
              <td className="dash-sensor-id">{sensor.sensor_id}</td>
              <td>
                <span className={'dash-status ' + sensorStatusClass(sensor)}>
                  <i />{sensorStatusLabel(sensor)}
                </span>
              </td>
              <td>{number(sensor.total_events)}</td>
              <td>{number(sensor.live_events)}</td>
              <td>{number(sensor.sample_events)}</td>
              <td className="dash-time-cell">{dateTime(sensorLastSeen(sensor))}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function Metric({ label, value, note, accent }) {
  return (
    <div className={'dash-metric' + (accent ? ' ' + accent : '')}>
      <span>{label}</span>
      <strong>{number(value)}</strong>
      <small>{note}</small>
    </div>
  )
}

function severityMeta(value) {
  const key = String(value ?? '').trim().toLowerCase()
  const map = {
    '0': ['critical', 'Critical'], critical: ['critical', 'Critical'],
    '1': ['high', 'High'], high: ['high', 'High'],
    '2': ['medium', 'Medium'], medium: ['medium', 'Medium'],
    '3': ['low', 'Low'], low: ['low', 'Low'],
    '4': ['informational', 'Info'], info: ['informational', 'Info'],
    informational: ['informational', 'Info'],
  }
  const [tone, label] = map[key] || ['unknown', 'Unclassified']
  return { tone, label }
}

function workflowLabel(value) {
  return ({
    new: 'Belum ditinjau',
    investigating: 'Investigasi',
    resolved: 'Selesai',
    false_positive: 'False positive',
  })[value] || 'Belum ditinjau'
}

function HealthChip({ label, status, optional = false }) {
  const tone = status === 'active' || status === 'healthy' || status === 'connected' || status === 'online'
    ? 'ok'
    : status === 'degraded' || status === 'unknown' || optional
      ? 'warn'
      : 'bad'
  const value = tone === 'ok' ? 'Aktif' : tone === 'warn' ? 'Perlu cek' : 'Offline'
  return (
    <span className={'tw-health-chip ' + tone} title={label + ': ' + value}>
      <i />
      <b>{label}</b>
      <small>{value}</small>
    </span>
  )
}

function ResourceMeter({ label, value, note, warningAt = 75, criticalAt = 90 }) {
  const numeric = Number(value)
  const valid = Number.isFinite(numeric)
  const bounded = valid ? Math.max(0, Math.min(100, numeric)) : 0
  const tone = !valid ? 'muted' : numeric >= criticalAt ? 'critical' : numeric >= warningAt ? 'warning' : 'normal'
  return (
    <div className="tw-resource-item">
      <div className="tw-resource-label"><span>{label}</span><strong>{valid ? numeric.toFixed(1) + '%' : '—'}</strong></div>
      <div className="tw-resource-track"><i className={tone} style={{ width: bounded + '%' }} /></div>
      <small>{note}</small>
    </div>
  )
}

function OverviewTopology({ data, onNavigate }) {
  const edges = [...(data?.edges || [])]
    .filter((edge) => edge.source && edge.target)
    .sort((a, b) => (Number(b.event_count) || 0) - (Number(a.event_count) || 0))
    .slice(0, 3)

  return (
    <section className="tw-panel tw-topology-preview">
      <div className="tw-panel-heading compact">
        <div>
          <span className="tw-eyebrow">NETWORK TOPOLOGY</span>
          <h2>Peta relasi endpoint</h2>
          <p>Alur komunikasi berdasarkan pasangan IP pada event flow.</p>
        </div>
        <button className="tw-detail-link" onClick={() => onNavigate('topology')}>
          Lihat peta <ArrowRight size={14} />
        </button>
      </div>

      {edges.length ? (
        <>
          <div className="tw-topology-svg-wrap">
            <svg
              className="tw-topology-svg"
              viewBox="0 0 900 116"
              role="img"
              aria-label="Peta tiga relasi komunikasi IP sumber ke IP tujuan berdasarkan data flow Suricata"
            >
              <defs>
                <marker id="tw-overview-topology-arrow" markerWidth="7" markerHeight="7" refX="5.5" refY="3.5" orient="auto">
                  <path d="M0 0 L7 3.5 L0 7 Z" fill="#31b8d5" />
                </marker>
              </defs>
              <text className="tw-topology-column-label" x="18" y="10">IP SUMBER</text>
              <text className="tw-topology-column-label" x="665" y="10">IP TUJUAN</text>
              {edges.map((edge, index) => {
                const y = 27 + index * 36
                const protocol = String(edge.protocol || 'UNKNOWN').toUpperCase()
                return (
                  <g key={edge.source + '-' + edge.target + '-' + protocol}>
                    <path
                      className="tw-topology-link"
                      d={`M 238 ${y} C 335 ${y}, 555 ${y}, 650 ${y}`}
                      markerEnd="url(#tw-overview-topology-arrow)"
                    />
                    <rect className="tw-topology-node source" x="16" y={y - 13} width="222" height="26" rx="5" />
                    <circle className="tw-topology-node-dot source" cx="29" cy={y} r="4" />
                    <text className="tw-topology-ip source" x="42" y={y + 4}>{edge.source}</text>

                    <rect className="tw-topology-edge-label" x="385" y={y - 12} width="130" height="24" rx="5" />
                    <text className="tw-topology-protocol" x="450" y={y - 1}>{protocol}</text>
                    <text className="tw-topology-count" x="450" y={y + 8}>{number(edge.event_count)} event</text>

                    <rect className="tw-topology-node destination" x="650" y={y - 13} width="234" height="26" rx="5" />
                    <circle className="tw-topology-node-dot destination" cx="664" cy={y} r="4" />
                    <text className="tw-topology-ip destination" x="677" y={y + 4}>{edge.target}</text>
                  </g>
                )
              })}
            </svg>
          </div>
          <div className="tw-topology-foot">
            <span><i className="source" /> Sumber</span>
            <span><i className="destination" /> Tujuan</span>
            <small>{number(data?.nodes?.length)} endpoint · {number(data?.edges?.length)} relasi flow · 24 jam</small>
          </div>
        </>
      ) : (
        <div className="tw-topology-empty">
          <EmptyState
            title="Belum ada relasi flow"
            description="Peta akan terbentuk setelah sensor menerima event flow dengan IP sumber dan tujuan."
          />
        </div>
      )}
    </section>
  )
}

function Overview({ summary, events, sensors, alerts, threatSummary, traffic, health, topology, onNavigate, onInvestigate, isSecurity, updatedAt }) {
  const stats = summary?.summary || {}
  const distribution = summary?.event_distribution || []
  const timeline = traffic?.timeline || []
  const maxHour = Math.max(1, ...timeline.map((item) => Number(item.event_count) || 0))
  const severityRows = threatSummary?.severity_distribution || []
  const workflowRows = threatSummary?.workflow_distribution || []
  const severityTotals = Object.fromEntries(severityRows.map((item) => [item.severity, Number(item.total) || 0]))
  const workflowTotals = Object.fromEntries(workflowRows.map((item) => [item.status, Number(item.total) || 0]))
  const liveSensors = sensors.filter((sensor) => Number(sensor.live_events) > 0)
  const sampleSensors = sensors.filter((sensor) => Number(sensor.live_events) <= 0 && Number(sensor.sample_events) > 0)
  const onlineSensors = liveSensors.filter((sensor) => sensor.status === 'online').length
  const system = health?.system
  const services = system?.services || {}
  const checkpointHealthy = system?.collector?.status === 'healthy'
  const collectorStatus = services.collector?.status === 'active' && checkpointHealthy ? 'active' : 'degraded'
  const openAlerts = (workflowTotals.new || 0) + (workflowTotals.investigating || 0)
  const highPriorityAlerts = (severityTotals.critical || 0) + (severityTotals.high || 0)
  const maxSeverity = Math.max(1, ...severityRows.map((item) => Number(item.total) || 0))
  const maxWorkflow = Math.max(1, ...workflowRows.map((item) => Number(item.total) || 0))
  const maxEventType = Math.max(1, ...distribution.map((item) => Number(item.total) || 0))
  const latestEvent = stats.last_event_at ? shortTime(stats.last_event_at) : 'Belum ada event'
  const healthChecked = system?.checked_at
    ? shortTime(new Date(system.checked_at * 1000).toISOString())
    : updatedAt ? shortTime(updatedAt) : 'Belum diperiksa'
  const overallHealthy = health?.status === 'healthy'
  const hasWarnings = Boolean(system?.warnings?.length || system?.core_failures?.length)
  const warningLabels = {
    disk_usage_high: 'Pemakaian disk tinggi',
    memory_usage_high: 'Pemakaian RAM tinggi',
    ai_runtime_unavailable: 'Layanan AI tidak tersedia',
    backend: 'Backend bermasalah',
    dashboard: 'Dashboard bermasalah',
    collector: 'Collector bermasalah',
    suricata: 'Suricata bermasalah',
    collector_checkpoint: 'Checkpoint Collector perlu diperiksa',
  }
  const warnings = [
    ...(system?.core_failures || []),
    ...(system?.warnings || []),
  ].filter((value, index, values) => values.indexOf(value) === index)
  const latestAlerts = alerts.slice(0, 6)

  return (
    <div className="tw-overview">
      <section className="tw-health-strip">
        <div className={'tw-health-overall ' + (overallHealthy ? (hasWarnings ? 'warning' : 'healthy') : 'critical')}>
          <span className="tw-health-orb"><i /></span>
          <div>
            <strong>{overallHealthy ? (hasWarnings ? 'Sistem berjalan dengan catatan' : 'Sistem beroperasi normal') : 'Perlu pemeriksaan sistem'}</strong>
            <small>Health check {healthChecked}</small>
          </div>
        </div>
        <div className="tw-health-services">
          <HealthChip label="API" status={health?.status ? 'active' : 'offline'} />
          <HealthChip label="Database" status={health?.database === 'connected' ? 'active' : 'offline'} />
          {isSecurity && (
            <>
              <HealthChip label="Suricata" status={services.suricata?.status || 'unknown'} />
              <HealthChip label="Collector" status={collectorStatus} />
              <HealthChip label="Dashboard" status={services.dashboard?.status || 'unknown'} />
              <HealthChip label="AI runtime" status={services.ollama?.status || 'unknown'} optional />
            </>
          )}
        </div>
        <button className="tw-detail-link" onClick={() => onNavigate('system')}>
          Detail sistem <ArrowRight size={14} />
        </button>
      </section>

      {hasWarnings && (
        <div className="tw-warning-banner" role="status">
          <AlertTriangle size={15} />
          <div>
            <strong>Perhatian operasional</strong>
            <span>{warnings.map((item) => warningLabels[item] || item.replaceAll('_', ' ')).join(' · ')}</span>
          </div>
          <button onClick={() => onNavigate('system')}>Periksa</button>
        </div>
      )}

      <section className="tw-kpi-grid" aria-label="Indikator utama">
        <article className="tw-kpi-card events">
          <div className="tw-kpi-head"><span>Event masuk · 24 jam</span><Activity size={17} /></div>
          <strong>{number(stats.events_last_24h)}</strong>
          <small>{number(stats.total_events)} total event tersimpan</small>
        </article>
        {isSecurity ? (
          <>
            <article className="tw-kpi-card alerts">
              <div className="tw-kpi-head"><span>Security alert · 24 jam</span><ShieldAlert size={17} /></div>
              <strong>{number(threatSummary?.alerts_last_24h)}</strong>
              <small>{number(threatSummary?.total_alerts)} alert tercatat keseluruhan</small>
            </article>
            <article className="tw-kpi-card backlog">
              <div className="tw-kpi-head"><span>Antrean penanganan</span><Clock3 size={17} /></div>
              <strong>{number(openAlerts)}</strong>
              <small>{number(workflowTotals.new || 0)} belum ditinjau · {number(workflowTotals.investigating || 0)} investigasi</small>
            </article>
            <article className="tw-kpi-card sensors">
              <div className="tw-kpi-head"><span>Sensor LIVE online</span><Wifi size={17} /></div>
              <strong>{number(onlineSensors)}<em> / {number(liveSensors.length)}</em></strong>
              <small>{number(sampleSensors.length)} sensor SAMPLE dipisahkan</small>
            </article>
          </>
        ) : (
          <>
            <article className="tw-kpi-card total">
              <div className="tw-kpi-head"><span>Total event</span><Database size={17} /></div>
              <strong>{number(stats.total_events)}</strong>
              <small>Data simulasi tersimpan</small>
            </article>
            <article className="tw-kpi-card sensors">
              <div className="tw-kpi-head"><span>Sensor SAMPLE</span><Database size={17} /></div>
              <strong>{number(sampleSensors.length)}</strong>
              <small>Data simulasi, bukan status koneksi aktif</small>
            </article>
            <article className="tw-kpi-card source">
              <div className="tw-kpi-head"><span>Sumber data</span><ShieldCheck size={17} /></div>
              <strong>DEMO</strong>
              <small>{number(stats.sample_events)} event simulasi</small>
            </article>
          </>
        )}
      </section>

      <div className="tw-overview-grid">
        <div className="tw-overview-main">
          <section className="tw-panel tw-activity-panel">
            <div className="tw-panel-heading">
              <div>
                <span className="tw-eyebrow">NETWORK ACTIVITY</span>
                <h2>Volume event 24 jam terakhir</h2>
                <p>Jumlah event yang diterima setiap jam. Data berasal dari log Suricata.</p>
              </div>
              <div className="tw-panel-total">
                <strong>{number(traffic?.summary?.total_events ?? stats.events_last_24h)}</strong>
                <small>EVENT / 24 JAM</small>
              </div>
            </div>
            {timeline.length ? (
              <>
                <div className="tw-chart-bars" role="img" aria-label="Grafik volume event per jam selama 24 jam terakhir">
                  {timeline.map((item, index) => {
                    const count = Number(item.event_count) || 0
                    const height = count ? Math.max(5, count / maxHour * 100) : 2
                    const label = item.hour ? new Date(item.hour).toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' }) : '—'
                    return (
                      <div className="tw-chart-column" key={item.hour || index} title={label + ' · ' + number(count) + ' event'}>
                        <i className={index === timeline.length - 1 ? 'latest' : ''} style={{ height: height + '%' }} />
                      </div>
                    )
                  })}
                </div>
                <div className="tw-chart-axis">
                  <span>24 jam lalu</span><span>18 jam</span><span>12 jam</span><span>6 jam</span><span>Sekarang</span>
                </div>
              </>
            ) : (
              <EmptyState title="Belum ada data aktivitas" description="Grafik akan terisi setelah event diterima sensor." />
            )}
            <div className="tw-chart-foot">
              <span><i /> Aktivitas jaringan</span>
              <span>Event terakhir: {latestEvent}</span>
              <button onClick={() => onNavigate('traffic')}>Analisis traffic <ArrowRight size={13} /></button>
            </div>
          </section>

          <section className="tw-panel tw-recent-panel">
            <div className="tw-panel-heading compact">
              <div>
                <span className="tw-eyebrow">LATEST ACTIVITY</span>
                <h2>{isSecurity ? 'Alert terbaru' : 'Event terbaru'}</h2>
                <p>{isSecurity ? 'Prioritaskan alert yang belum ditinjau.' : 'Aktivitas terbaru dari data simulasi.'}</p>
              </div>
              <button className="tw-detail-link" onClick={() => onNavigate(isSecurity ? 'alerts' : 'events')}>
                Lihat semua <ArrowRight size={14} />
              </button>
            </div>
            {isSecurity ? (
              latestAlerts.length ? (
                <div className="tw-alert-feed">
                  {latestAlerts.map((item) => {
                    const severity = severityMeta(item.alert?.severity)
                    return (
                      <button className="tw-alert-feed-row" key={item.event_id} onClick={() => onInvestigate(item.event_id)}>
                        <span className={'tw-severity-tag ' + severity.tone}>{severity.label}</span>
                        <span className="tw-alert-feed-main">
                          <strong>{item.alert?.signature || item.alert?.category || 'Suricata alert'}</strong>
                          <small>{item.src_ip || '—'} <b>→</b> {item.dest_ip || '—'} · {item.proto || 'Protocol unknown'}</small>
                        </span>
                        <span className="tw-alert-feed-meta">
                          <b>{workflowLabel(item.workflow_status || 'new')}</b>
                          <small>{shortTime(item.received_at)}</small>
                        </span>
                        <ArrowRight size={14} />
                      </button>
                    )
                  })}
                </div>
              ) : (
                <EmptyState title="Belum ada alert" description="Alert Suricata akan muncul di bagian ini." />
              )
            ) : (
              <EventTable items={events.slice(0, 6)} />
            )}
          </section>

          <OverviewTopology data={topology} onNavigate={onNavigate} />
        </div>

        <aside className="tw-overview-side">
          {isSecurity ? (
            <>
              <section className="tw-panel tw-severity-panel">
                <div className="tw-panel-heading compact">
                  <div><span className="tw-eyebrow">THREAT LEVEL</span><h2>Distribusi severity</h2></div>
                  <button className="tw-detail-link" onClick={() => onNavigate('threats')} aria-label="Buka ringkasan ancaman"><ArrowRight size={14} /></button>
                </div>
                <div className="tw-severity-list">
                  {[
                    ['critical', 'Critical'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['informational', 'Info'],
                  ].map(([key, label]) => {
                    const total = severityTotals[key] || 0
                    return (
                      <div className="tw-severity-row" key={key}>
                        <span className={'tw-severity-dot ' + key} />
                        <span className="tw-severity-name">{label}</span>
                        <strong>{number(total)}</strong>
                        <div className="tw-severity-track"><i className={key} style={{ width: (total / maxSeverity * 100) + '%' }} /></div>
                      </div>
                    )
                  })}
                </div>
                <div className="tw-severity-foot">
                  <span><b>{number(highPriorityAlerts)}</b> alert critical/high</span>
                  <span>{number(threatSummary?.total_alerts)} total</span>
                </div>
              </section>

              <section className="tw-panel tw-workflow-panel">
                <div className="tw-panel-heading compact">
                  <div><span className="tw-eyebrow">RESPONSE QUEUE</span><h2>Status penanganan</h2></div>
                  <button className="tw-detail-link" onClick={() => onNavigate('alerts')} aria-label="Buka antrean alert"><ArrowRight size={14} /></button>
                </div>
                <div className="tw-workflow-grid">
                  {[
                    ['new', 'Belum ditinjau'], ['investigating', 'Investigasi'],
                    ['resolved', 'Selesai'], ['false_positive', 'False positive'],
                  ].map(([key, label]) => (
                    <div className={'tw-workflow-item ' + key} key={key}>
                      <strong>{number(workflowTotals[key] || 0)}</strong>
                      <span>{label}</span>
                      <i><b style={{ width: ((workflowTotals[key] || 0) / maxWorkflow * 100) + '%' }} /></i>
                    </div>
                  ))}
                </div>
                {openAlerts > 0 && (
                  <button className="tw-queue-action" onClick={() => onNavigate('alerts')}>
                    Buka {number(openAlerts)} alert yang belum selesai <ArrowRight size={13} />
                  </button>
                )}
              </section>
            </>
          ) : (
            <section className="tw-panel tw-eventmix-panel">
              <div className="tw-panel-heading compact">
                <div><span className="tw-eyebrow">EVENT COMPOSITION</span><h2>Komposisi event</h2></div>
              </div>
              <div className="tw-eventmix-list">
                {distribution.slice(0, 6).map((item) => {
                  const total = Number(item.total) || 0
                  return (
                    <div className="tw-eventmix-row" key={item.event_type}>
                      <div><span>{eventName(item.event_type)}</span><strong>{number(total)}</strong></div>
                      <i><b style={{ width: (total / maxEventType * 100) + '%' }} /></i>
                    </div>
                  )
                })}
                {!distribution.length && <EmptyState title="Belum ada distribusi" description="Data akan muncul setelah event tersimpan." />}
              </div>
            </section>
          )}

          <section className="tw-panel tw-sensors-panel">
            <div className="tw-panel-heading compact">
              <div><span className="tw-eyebrow">SENSOR STATUS</span><h2>Sensor jaringan</h2></div>
              <button className="tw-detail-link" onClick={() => onNavigate('sensors')} aria-label="Buka daftar sensor"><ArrowRight size={14} /></button>
            </div>
            {sensors.length ? (
              <div className="tw-sensor-feed">
                {sensors.slice(0, 5).map((sensor) => (
                  <div className="tw-sensor-feed-row" key={sensor.sensor_id}>
                    <span className={'tw-sensor-state ' + sensorStatusClass(sensor)}><i /></span>
                    <div><strong>{sensor.sensor_id}</strong><small>{number(sensor.total_events)} event · terakhir {shortTime(sensorLastSeen(sensor))}</small></div>
                    <b className={sensorStatusClass(sensor)}>{sensorStatusLabel(sensor)}</b>
                  </div>
                ))}
              </div>
            ) : (
              <EmptyState title="Belum ada sensor" description="Menunggu event pertama dari sensor." />
            )}
          </section>
        </aside>
      </div>

      {isSecurity && system && (
        <section className="tw-resource-strip">
          <div className="tw-resource-title">
            <span className="tw-eyebrow">HOST MONITORING</span>
            <strong>Penggunaan sumber daya</strong>
          </div>
          <ResourceMeter label="CPU" value={system.cpu?.usage_percent} note="Penggunaan prosesor" warningAt={75} criticalAt={90} />
          <ResourceMeter label="RAM" value={system.memory?.used_percent} note="Memori terpakai" warningAt={80} criticalAt={90} />
          <ResourceMeter label="Disk" value={system.disk?.used_percent} note="Ruang penyimpanan" warningAt={80} criticalAt={90} />
          <div className="tw-resource-item tw-backlog-item">
            <div className="tw-resource-label"><span>Collector backlog</span><strong>{formatBytes(system.collector?.backlog_bytes)}</strong></div>
            <div className="tw-backlog-status"><i className={checkpointHealthy ? 'ok' : 'bad'} />{checkpointHealthy ? 'Checkpoint sinkron' : 'Perlu pemeriksaan'}</div>
            <small>Data EVE yang belum diproses</small>
          </div>
        </section>
      )}

      <div className="tw-overview-footnote">
        <span><i className="live" /> Live: {number(stats.live_events)} event</span>
        <span><i className="sample" /> Sample: {number(stats.sample_events)} event</span>
        <span>Update terakhir {updatedAt ? shortTime(updatedAt) : '—'}</span>
        <span className="tw-footnote-note">Monitoring pasif · Tidak ada pemblokiran otomatis</span>
      </div>
    </div>
  )
}

export default function Dashboard({ user, onLogout }) {
  const [activePage, setActivePage] = useState('overview')
  const [summary, setSummary] = useState(null)
  const [events, setEvents] = useState([])
  const [alerts, setAlerts] = useState([])
  const [sensors, setSensors] = useState([])
  const [health, setHealth] = useState(null)
  const [pagination, setPagination] = useState({ total: 0, limit: 20, offset: 0 })
  const [traffic, setTraffic] = useState(null)
  const [trafficHours, setTrafficHours] = useState(24)
  const [topology, setTopology] = useState(null)
  const [topologyHours, setTopologyHours] = useState(24)
  const [threatSummary, setThreatSummary] = useState(null)
  const [topIps, setTopIps] = useState([])
  const [incident, setIncident] = useState(null)
  const [selectedIncidentId, setSelectedIncidentId] = useState('')
  const [investigationQuery, setInvestigationQuery] = useState('')
  const [aiStatus, setAiStatus] = useState(null)
  const [aiSelectedEventId, setAiSelectedEventId] = useState('')
  const [aiResult, setAiResult] = useState(null)
  const [aiError, setAiError] = useState('')
  const [aiLoading, setAiLoading] = useState(false)
  const [commanderStatus, setCommanderStatus] = useState(null)
  const [commanderSelectedEventId, setCommanderSelectedEventId] = useState('')
  const [commanderResult, setCommanderResult] = useState(null)
  const [commanderError, setCommanderError] = useState('')
  const [commanderLoading, setCommanderLoading] = useState(false)
  const [alertFilters, setAlertFilters] = useState({ q: '', workflow_status: '', severity: '' })
  const [savingEventId, setSavingEventId] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [updatedAt, setUpdatedAt] = useState(null)
  const [refreshKey, setRefreshKey] = useState(0)
  const [queryDraft, setQueryDraft] = useState('')
  const [filters, setFilters] = useState({ q: '', source_type: '', event_type: '' })
  const [pageOffset, setPageOffset] = useState(0)

  const isAdmin = user?.role === 'admin'
  const isSecurity = user?.role === 'security' || isAdmin
  const visibleNav = useMemo(
    () => NAV_ITEMS.filter((item) =>
      (!item.securityOnly || isSecurity) && (!item.adminOnly || isAdmin)
    ),
    [isSecurity, isAdmin]
  )

  useEffect(() => {
    let active = true

    async function loadPage() {
      setLoading(true)
      setError('')

      try {
        if (activePage === 'overview') {
          const requests = [
            apiGet('/dashboard/summary'),
            apiGet('/events?limit=12&offset=0'),
            apiGet('/sensors'),
            apiGet('/system/health'),
            apiGet('/network/traffic?hours=24'),
            apiGet('/network/topology?hours=24&limit=12').catch(() => null),
          ]
          if (isSecurity) {
            requests.push(apiGet('/alerts?limit=6&offset=0'))
            requests.push(apiGet('/threats/summary'))
          }
          const result = await Promise.all(requests)
          if (!active) return
          setSummary(result[0])
          setEvents(result[1].items || [])
          setSensors(result[2].items || [])
          setHealth(result[3])
          setTraffic(result[4])
          setTopology(result[5])
          if (isSecurity) {
            setAlerts(result[6].items || [])
            setThreatSummary(result[7])
          } else {
            setAlerts([])
            setThreatSummary(null)
          }
        } else if (activePage === 'traffic') {
          const result = await apiGet(`/network/traffic?hours=${trafficHours}`)
          if (!active) return
          setTraffic(result)
        } else if (activePage === 'events') {
          const params = new URLSearchParams({ limit: '20', offset: String(pageOffset) })
          if (filters.q) params.set('q', filters.q)
          if (filters.source_type) params.set('source_type', filters.source_type)
          if (filters.event_type) params.set('event_type', filters.event_type)
          const result = await apiGet('/events?' + params.toString())
          if (!active) return
          setEvents(result.items || [])
          setPagination(result.pagination || { total: 0, limit: 20, offset: pageOffset })
        } else if (activePage === 'topology') {
          const result = await apiGet(`/network/topology?hours=${topologyHours}&limit=40`)
          if (!active) return
          setTopology(result)
        } else if (activePage === 'threats') {
          const result = await apiGet('/threats/summary')
          if (!active) return
          setThreatSummary(result)
        } else if (activePage === 'top-ips') {
          const result = await apiGet('/threats/top-ips?limit=20')
          if (!active) return
          setTopIps(result.items || [])
        } else if (activePage === 'investigation') {
          const result = await apiGet('/alerts?limit=50&offset=0')
          if (!active) return
          const items = result.items || []
          setAlerts(items)
          const preferredAlert = investigationQuery
            ? items.find((item) => item.src_ip === investigationQuery || item.dest_ip === investigationQuery)
            : null
          const selectedMatchesQuery = items.some((item) =>
            item.event_id === selectedIncidentId && (!investigationQuery || item.src_ip === investigationQuery || item.dest_ip === investigationQuery)
          )
          const selectedId = selectedMatchesQuery
            ? selectedIncidentId
            : (preferredAlert?.event_id || items[0]?.event_id || '')
          if (selectedId !== selectedIncidentId) setSelectedIncidentId(selectedId)
          if (selectedId) {
            const detail = await apiGet(`/incidents/${encodeURIComponent(selectedId)}`)
            if (!active) return
            setIncident(detail)
          } else {
            setIncident(null)
          }
        } else if (activePage === 'ai-analysis') {
          const [statusResult, alertResult] = await Promise.all([
            apiGet('/ai/status'),
            apiGet('/alerts?limit=30&offset=0'),
          ])
          if (!active) return
          setAiStatus(statusResult)
          setAlerts(alertResult.items || [])
          if (alertResult.items?.length) {
            setAiSelectedEventId((current) => current || alertResult.items[0].event_id)
          }
        } else if (activePage === 'ai-commander') {
          const [statusResult, alertResult] = await Promise.all([
            apiGet('/commander/status'),
            apiGet('/alerts?limit=30&offset=0'),
          ])
          if (!active) return
          setCommanderStatus(statusResult)
          setAlerts(alertResult.items || [])
          if (alertResult.items?.length) {
            setCommanderSelectedEventId((current) => current || alertResult.items[0].event_id)
          }
        } else if (activePage === 'alerts') {
          const params = new URLSearchParams({ limit: '20', offset: String(pageOffset) })
          if (alertFilters.q.trim()) params.set('q', alertFilters.q.trim())
          if (alertFilters.workflow_status) params.set('workflow_status', alertFilters.workflow_status)
          if (alertFilters.severity) params.set('severity', alertFilters.severity)
          const result = await apiGet('/alerts?' + params.toString())
          if (!active) return
          setAlerts(result.items || [])
          setPagination(result.pagination || { total: 0, limit: 20, offset: pageOffset })
        } else if (activePage === 'sensors') {
          const [sensorResult, healthResult] = await Promise.all([
            apiGet('/sensors'),
            apiGet('/system/health').catch(() => null),
          ])
          if (!active) return
          setSensors(sensorResult.items || [])
          if (healthResult) setHealth(healthResult)
        } else if (activePage === 'system') {
          const result = await apiGet('/system/health')
          if (!active) return
          setHealth(result)
        }

        if (active) setUpdatedAt(new Date())
      } catch (loadError) {
        if (!active) return
        if (loadError.status === 401) {
          await onLogout('Sesi login telah berakhir. Silakan masuk kembali.')
          return
        }
        setError(loadError.message || 'Terjadi kesalahan saat mengambil data.')
      } finally {
        if (active) setLoading(false)
      }
    }

    loadPage()
    return () => { active = false }
  }, [activePage, filters, alertFilters, pageOffset, refreshKey, isSecurity, onLogout, trafficHours, topologyHours, selectedIncidentId, investigationQuery])

  function navigate(page) {
    setActivePage(page)
    setPageOffset(0)
    if (page !== 'investigation') setInvestigationQuery('')
    setError('')
  }

  function investigateSourceIp(ip) {
    setInvestigationQuery(ip)
    setSelectedIncidentId('')
    navigate('investigation')
  }

  function openIncident(eventId) {
    setInvestigationQuery('')
    setSelectedIncidentId(eventId)
    navigate('investigation')
  }

  function applyFilters(event) {
    event.preventDefault()
    setPageOffset(0)
    setFilters({
      q: queryDraft.trim(),
      source_type: event.currentTarget.elements.source_type.value,
      event_type: event.currentTarget.elements.event_type.value,
    })
  }

  function applyAlertFilters(nextFilters) {
    setAlertFilters(nextFilters)
    setPageOffset(0)
    setRefreshKey((value) => value + 1)
  }

  async function saveAlertWorkflow(eventId, updates) {
    setSavingEventId(eventId)
    setError('')
    try {
      const result = await apiRequest(`/alerts/${encodeURIComponent(eventId)}/workflow`, {
        method: 'PATCH',
        body: updates,
      })
      const workflow = result.workflow
      setAlerts((current) => current.map((item) => item.event_id === eventId ? {
        ...item,
        workflow_status: workflow.status,
        assigned_to: workflow.assigned_to,
        workflow_notes: workflow.notes,
        workflow_updated_by: workflow.updated_by,
        workflow_updated_at: workflow.updated_at,
      } : item))
      setRefreshKey((value) => value + 1)
    } catch (saveError) {
      if (saveError.status === 401) {
        await onLogout('Sesi login telah berakhir. Silakan masuk kembali.')
        return
      }
      setError(saveError.message || 'Perubahan alert tidak dapat disimpan.')
    } finally {
      setSavingEventId('')
    }
  }

  async function runAIAnalysis() {
    if (!aiSelectedEventId) return
    setAiLoading(true)
    setAiError('')
    setAiResult(null)
    try {
      const result = await apiRequest('/ai/analyze', {
        method: 'POST',
        body: { event_id: aiSelectedEventId },
      })
      setAiResult(result)
    } catch (analysisError) {
      if (analysisError.status === 401) {
        await onLogout('Sesi login telah berakhir. Silakan masuk kembali.')
        return
      }
      setAiError(analysisError.message || 'Analisis AI gagal dijalankan.')
    } finally {
      setAiLoading(false)
    }
  }

  async function runCommanderInvestigation() {
    if (!commanderSelectedEventId) return
    setCommanderLoading(true)
    setCommanderError('')
    setCommanderResult(null)
    try {
      const result = await apiRequest('/commander/investigate', {
        method: 'POST',
        body: { event_id: commanderSelectedEventId },
      })
      setCommanderResult(result)
    } catch (investigationError) {
      if (investigationError.status === 401) {
        await onLogout('Sesi login telah berakhir. Silakan masuk kembali.')
        return
      }
      setCommanderError(investigationError.message || 'AI Commander gagal menjalankan investigasi.')
    } finally {
      setCommanderLoading(false)
    }
  }

  const pageTitle = {
    overview: 'Ringkasan jaringan',
    traffic: 'Network traffic monitoring',
    events: 'Network events',
    topology: 'Network topology',
    threats: 'Threat summary',
    'top-ips': 'Top source IPs',
    investigation: 'Incident investigation',
    'ai-commander': 'AI Commander',
    'ai-analysis': 'AI threat analysis',
    alerts: 'Alert management',
    sensors: 'Sensor jaringan',
    system: 'Kesehatan sistem',
    users: 'Manajemen pengguna',
    audit: 'Audit trail',
    retention: 'Data retention',
  }[activePage]

  const pageDescription = {
    overview: 'Status layanan, sensor, volume jaringan, dan antrean keamanan dalam satu tampilan.',
    traffic: 'Pantau volume event, flow, protokol, dan byte yang tercatat sensor.',
    events: 'Telusuri event yang sudah dinormalisasi dan disimpan di database.',
    topology: 'Lihat relasi endpoint berdasarkan pasangan IP pada event flow.',
    threats: 'Ringkasan alert berdasarkan severity, kategori, dan status penanganan.',
    'top-ips': 'IP sumber yang paling sering muncul pada event alert.',
    investigation: 'Telusuri bukti alert dan event jaringan yang berkaitan.',
    'ai-commander': 'Pusat koordinasi investigasi yang menerima laporan Network Agent dan membantu analis menilai bukti.',
    'ai-analysis': 'Gunakan model AI lokal untuk membantu proses triase alert.',
    alerts: 'Kelola status, penanggung jawab, dan catatan tindak lanjut alert.',
    sensors: 'Pantau sensor LIVE dan pisahkan data SAMPLE/DEMO agar tidak terbaca sebagai sensor offline.',
    system: 'Status layanan yang saat ini dilaporkan oleh Backend.',
    users: 'Kelola akun dan hak akses pengguna TrustWall.',
    audit: 'Telusuri aktivitas autentikasi, administrator, dan perubahan alert.',
    retention: 'Tinjau kandidat retensi sebelum kebijakan pengarsipan diterapkan.',
  }[activePage]

  const totalPages = Math.max(1, Math.ceil((pagination.total || 0) / (pagination.limit || 20)))
  const currentPage = Math.floor((pagination.offset || 0) / (pagination.limit || 20)) + 1

  return (
    <div className="dash-shell" data-theme="dark">
      <NetworkBackdrop />
      <aside className="dash-sidebar">
        <a className="dash-brand" href="#dashboard" onClick={(event) => { event.preventDefault(); navigate('overview') }}>
          <BrandMark />
          <span>TrustWall<small>NETWORK SECURITY</small></span>
        </a>

        <div className="dash-nav-caption">WORKSPACE</div>
        <nav className="dash-nav" aria-label="Navigasi dashboard">
          {visibleNav.map((item) => {
            const Icon = item.icon
            return (
              <button
                key={item.id}
                className={'dash-nav-item' + (activePage === item.id ? ' active' : '')}
                onClick={() => navigate(item.id)}
                aria-current={activePage === item.id ? 'page' : undefined}
              >
                <Icon size={18} strokeWidth={1.8} />
                <span>{item.label}</span>
              </button>
            )
          })}
        </nav>

        <div className="dash-sidebar-bottom">
          <div className="dash-sidebar-rule" />
          <div className="dash-workspace-note">
            <ShieldCheck size={17} />
            <div>
              <strong>Monitoring mode</strong>
              <span>Passive collection</span>
            </div>
          </div>
          <div className="dash-sidebar-version">MVP · 0.1.0</div>
        </div>
      </aside>

      <main className="dash-main">
        <header className="dash-topbar">
          <div className="dash-breadcrumb">
            <span>TrustWall</span><b>/</b><strong>{pageTitle}</strong>
          </div>
          <div className="dash-topbar-right">
            <div className="dash-api-indicator">
              <i className={health?.status ? 'ok' : ''} />
              <span>{health?.status ? 'API terhubung' : 'Status API'}</span>
            </div>
            <div className="dash-user">
              <span className="dash-avatar">{(user?.username || 'U').slice(0, 1).toUpperCase()}</span>
              <span className="dash-user-meta">
                <strong>{user?.username || 'User'}</strong>
                <small>{isAdmin ? 'Administrator' : isSecurity ? 'IT Security' : 'Demo Viewer'}</small>
              </span>
            </div>
            <button className="dash-logout" onClick={onLogout} title="Keluar" aria-label="Keluar dari TrustWall">
              <LogOut size={17} />
            </button>
          </div>
        </header>

        <div className={'dash-content' + (activePage === 'overview' ? ' dash-content-overview' : '')}>
          <div className="dash-page-heading">
            <div>
              <h1>{pageTitle}</h1>
              <p>{pageDescription}</p>
            </div>
            <div className="dash-heading-actions">
              <span className="dash-updated">
                <Clock3 size={14} />
                {updatedAt ? 'Diperbarui ' + new Intl.DateTimeFormat('id-ID', { hour: '2-digit', minute: '2-digit' }).format(updatedAt) : 'Belum diperbarui'}
              </span>
              <button className="dash-refresh" onClick={() => setRefreshKey((value) => value + 1)} disabled={loading}>
                <RefreshCw size={15} className={loading ? 'spinning' : ''} />
                <span>Perbarui</span>
              </button>
            </div>
          </div>

          {error && (
            <div className="dash-error" role="alert">
              <AlertTriangle size={17} />
              <span>{error}</span>
              <button onClick={() => setRefreshKey((value) => value + 1)}>Coba lagi</button>
            </div>
          )}

          {loading ? (
            <div className="dash-loading">
              <span className="dash-loader" />
              <p>Mengambil data dari TrustWall API...</p>
            </div>
          ) : (
            <>
              {activePage === 'overview' && (
                <Overview
                  summary={summary}
                  events={events}
                  sensors={sensors}
                  alerts={alerts}
                  threatSummary={threatSummary}
                  traffic={traffic}
                  health={health}
                  topology={topology}
                  updatedAt={updatedAt}
                  onNavigate={navigate}
                  onInvestigate={openIncident}
                  isSecurity={isSecurity}
                />
              )}

              {activePage === 'events' && (
                <section className="dash-section dash-full-section">
                  <form className="dash-filter-bar" onSubmit={applyFilters}>
                    <label className="dash-search">
                      <span>Cari event</span>
                      <input
                        type="search"
                        value={queryDraft}
                        onChange={(event) => setQueryDraft(event.target.value)}
                        placeholder="IP, event ID, atau protocol"
                      />
                    </label>
                    <label>
                      <span>Sumber data</span>
                      <select name="source_type" defaultValue={isSecurity ? filters.source_type : 'SAMPLE'}>
                        {isSecurity ? (
                          <>
                            <option value="">Semua sumber</option>
                            <option value="LIVE">Live</option>
                            <option value="SAMPLE">Sample</option>
                          </>
                        ) : (
                          <option value="SAMPLE">Data simulasi</option>
                        )}
                      </select>
                    </label>
                    <label>
                      <span>Jenis event</span>
                      <select name="event_type" defaultValue={filters.event_type}>
                        <option value="">Semua jenis</option>
                        <option value="alert">Alert</option>
                        <option value="dns">DNS</option>
                        <option value="http">HTTP</option>
                        <option value="tls">TLS</option>
                        <option value="flow">Flow</option>
                      </select>
                    </label>
                    <button className="dash-filter-submit" type="submit">Terapkan filter</button>
                  </form>
                  <div className="dash-section-heading dash-table-heading">
                    <div>
                      <h2>Daftar event</h2>
                      <p>{number(pagination.total)} event ditemukan sesuai filter.</p>
                    </div>
                  </div>
                  <EventTable items={events} />
                  <div className="dash-pagination">
                    <span>Halaman {currentPage} dari {totalPages}</span>
                    <div>
                      <button
                        onClick={() => setPageOffset(Math.max(0, pageOffset - 20))}
                        disabled={pageOffset === 0}
                        aria-label="Halaman sebelumnya"
                      ><ChevronLeft size={17} /></button>
                      <button
                        onClick={() => setPageOffset(pageOffset + 20)}
                        disabled={pageOffset + 20 >= pagination.total}
                        aria-label="Halaman berikutnya"
                      ><ChevronRight size={17} /></button>
                    </div>
                  </div>
                </section>
              )}

              {activePage === 'traffic' && (
                <TrafficMonitoringPage
                  data={traffic}
                  hours={trafficHours}
                  onHoursChange={setTrafficHours}
                />
              )}

              {activePage === 'topology' && (
                <NetworkTopologyPage
                  data={topology}
                  hours={topologyHours}
                  onHoursChange={setTopologyHours}
                />
              )}

              {activePage === 'threats' && (
                <ThreatSummaryPage summary={threatSummary} onNavigate={navigate} />
              )}

              {activePage === 'top-ips' && (
                <TopSourceIPsPage items={topIps} onInvestigate={investigateSourceIp} />
              )}

              {activePage === 'investigation' && (
                <IncidentInvestigationPage
                  alerts={alerts}
                  incident={incident}
                  selectedEventId={selectedIncidentId}
                  initialQuery={investigationQuery}
                  onSelect={setSelectedIncidentId}
                  loading={loading}
                  onNavigate={navigate}
                />
              )}

              {activePage === 'ai-commander' && (
                <AICommanderPage
                  status={commanderStatus}
                  alerts={alerts}
                  selectedEventId={commanderSelectedEventId}
                  onSelectEvent={(value) => { setCommanderSelectedEventId(value); setCommanderResult(null); setCommanderError('') }}
                  result={commanderResult}
                  error={commanderError}
                  loading={commanderLoading}
                  onInvestigate={runCommanderInvestigation}
                  onRefresh={() => setRefreshKey((value) => value + 1)}
                />
              )}

              {activePage === 'ai-analysis' && (
                <AIThreatAnalysisPage
                  status={aiStatus}
                  alerts={alerts}
                  selectedEventId={aiSelectedEventId}
                  onSelectEvent={(value) => { setAiSelectedEventId(value); setAiResult(null); setAiError('') }}
                  result={aiResult}
                  error={aiError}
                  loading={aiLoading}
                  onAnalyze={runAIAnalysis}
                />
              )}

              {activePage === 'alerts' && (
                <AlertManagementPage
                  alerts={alerts}
                  pagination={pagination}
                  pageOffset={pageOffset}
                  onPageChange={setPageOffset}
                  filters={alertFilters}
                  onApplyFilters={applyAlertFilters}
                  onSaveWorkflow={saveAlertWorkflow}
                  savingEventId={savingEventId}
                />
              )}

              {activePage === 'sensors' && (
                <div className="dash-sensor-page">
                  <SensorMonitoringSummary items={sensors} health={health} isSecurity={isSecurity} />

                  {isSecurity && (
                    <section className="dash-section dash-full-section">
                      <div className="dash-section-heading dash-table-heading">
                        <div>
                          <h2>Sensor LIVE</h2>
                          <p>Sensor produksi yang mengirim event langsung ke Backend. Status dihitung dari event LIVE terakhir.</p>
                        </div>
                      </div>
                      <SensorTable
                        items={sensors.filter((sensor) => Number(sensor.live_events) > 0)}
                        emptyTitle="Belum ada sensor LIVE"
                        emptyDescription="Belum ada event produksi yang diterima dari sensor jaringan."
                      />
                    </section>
                  )}

                  <section className="dash-section dash-full-section">
                    <div className="dash-section-heading dash-table-heading">
                      <div>
                        <h2>Sensor SAMPLE / Demo</h2>
                        <p>Data simulasi untuk demonstrasi dan pengujian. Status Sample tidak berarti sensor mengalami gangguan.</p>
                      </div>
                    </div>
                    <SensorTable
                      items={sensors.filter((sensor) => Number(sensor.live_events) <= 0 && Number(sensor.sample_events) > 0)}
                      emptyTitle="Belum ada data SAMPLE"
                      emptyDescription="Data simulasi akan muncul setelah event SAMPLE tersedia."
                    />
                  </section>
                </div>
              )}

              {activePage === 'users' && isAdmin && (
                <UserManagementPage currentUser={user} />
              )}

              {activePage === 'audit' && isAdmin && <AuditLogPage />}
              {activePage === 'retention' && isAdmin && <RetentionPreviewPage />}

              {activePage === 'system' && (
                <div className="dash-admin-page">
                  <section className="dash-section dash-system-section">
                    <div className="dash-section-heading">
                      <div>
                        <h2>Status layanan TrustWall</h2>
                        <p>Health check Backend, database, sensor, Collector, Dashboard, dan AI runtime.</p>
                      </div>
                      <button className="dash-refresh" onClick={() => setRefreshKey((value) => value + 1)}>
                        <RefreshCw size={15} /> Perbarui
                      </button>
                    </div>
                    <div className="dash-service-list">
                      {health?.system && (
                        <div className="dash-service-row">
                          <div className="dash-service-icon"><ShieldCheck size={18} /></div>
                          <div><strong>Overall system</strong><small>Core component status</small></div>
                          <span className={'dash-status ' + (health.system.status === 'healthy' ? 'online' : 'offline')}>
                            <i />{health.system.status === 'healthy' ? 'Healthy' : 'Degraded'}
                          </span>
                        </div>
                      )}
                      <div className="dash-service-row">
                        <div className="dash-service-icon"><Activity size={18} /></div>
                        <div><strong>TrustWall API</strong><small>FastAPI application</small></div>
                        <span className={'dash-status ' + (health?.database === 'connected' ? 'online' : 'offline')}>
                          <i />{health?.database === 'connected' ? 'Connected' : 'Unavailable'}
                        </span>
                      </div>
                      <div className="dash-service-row">
                        <div className="dash-service-icon"><Database size={18} /></div>
                        <div><strong>Database</strong><small>SQLite storage</small></div>
                        <span className={'dash-status ' + (health?.database === 'connected' ? 'online' : 'offline')}>
                          <i />{health?.database === 'connected' ? 'Connected' : 'Unavailable'}
                        </span>
                      </div>
                      {health?.system?.services && Object.entries({
                        dashboard: 'Dashboard', collector: 'Suricata Collector', suricata: 'Suricata IDS', ollama: 'Ollama AI',
                      }).map(([key, label]) => {
                        const service = health.system.services[key]
                        const active = service?.status === 'active'
                        return (
                          <div className="dash-service-row" key={key}>
                            <div className="dash-service-icon"><Server size={18} /></div>
                            <div><strong>{label}</strong><small>{service?.substate || service?.status || 'Unknown'}{service?.restart_count ? ' · ' + service.restart_count + ' restart' : ''}</small></div>
                            <span className={'dash-status ' + (active ? 'online' : 'offline')}>
                              <i />{active ? 'Active' : service?.status || 'Unknown'}
                            </span>
                          </div>
                        )
                      })}
                    </div>
                  </section>

                  {health?.system && (
                    <>
                      <section className="dash-section dash-system-section">
                        <div className="dash-section-heading"><div><h2>Resource utilization</h2><p>Pemakaian sumber daya host saat health check terakhir.</p></div></div>
                        <div className="dash-system-metrics dash-resource-grid">
                          <Metric label="CPU" value={health.system.cpu?.usage_percent} note="Persentase penggunaan" />
                          <Metric label="RAM" value={health.system.memory?.used_percent} note="Persentase terpakai" />
                          <Metric label="Disk" value={health.system.disk?.used_percent} note="Persentase terpakai" />
                          <div className="dash-metric"><span>Database</span><strong>{formatBytes(health.system.database?.size_bytes)}</strong><small>Ukuran SQLite</small></div>
                          <div className="dash-metric"><span>WAL</span><strong>{formatBytes(health.system.database?.wal_size_bytes)}</strong><small>Write-ahead log</small></div>
                          <div className="dash-metric"><span>Collector backlog</span><strong>{formatBytes(health.system.collector?.backlog_bytes)}</strong><small>Event belum diproses</small></div>
                        </div>
                        <div className="dash-system-detail-grid">
                          <div><Cpu size={17} /><span>CPU load</span><strong>{health.system.cpu?.load_average?.map((value) => Number(value).toFixed(2)).join(' / ') || '—'}</strong></div>
                          <div><MemoryStick size={17} /><span>RAM tersedia</span><strong>{formatBytes(health.system.memory?.available_bytes)}</strong></div>
                          <div><HardDrive size={17} /><span>Disk tersedia</span><strong>{formatBytes(health.system.disk?.free_bytes)}</strong></div>
                          <div><Database size={17} /><span>SQLite mode</span><strong>{String(health.system.database?.journal_mode || '—').toUpperCase()}</strong></div>
                        </div>
                      </section>

                      <section className="dash-section dash-system-section">
                        <div className="dash-section-heading"><div><h2>Collector checkpoint</h2><p>Validasi posisi baca file EVE dan antrean event.</p></div></div>
                        <div className="dash-system-detail-grid">
                          <div><ShieldCheck size={17} /><span>Checkpoint</span><strong>{health.system.collector?.status || 'Unknown'}</strong></div>
                          <div><FileSearch size={17} /><span>Identitas file</span><strong>{health.system.collector?.source_inode_match ? 'Cocok' : 'Tidak cocok'}</strong></div>
                          <div><Database size={17} /><span>Offset</span><strong>{formatBytes(health.system.collector?.offset_bytes)}</strong></div>
                          <div><Clock3 size={17} /><span>Usia penulisan EVE</span><strong>{health.system.collector?.eve_last_write_age_seconds == null ? '—' : Math.round(health.system.collector.eve_last_write_age_seconds) + ' detik'}</strong></div>
                        </div>
                        {!!health.system.warnings?.length && <div className="dash-system-note"><strong>Perhatian sistem</strong><p>{health.system.warnings.join(' · ')}</p></div>}
                        {!!health.system.core_failures?.length && <div className="dash-error" role="status"><strong>Komponen perlu diperiksa:</strong> {health.system.core_failures.join(', ')}</div>}
                      </section>
                    </>
                  )}

                  {health?.metrics && (
                    <section className="dash-section dash-system-section">
                      <div className="dash-section-heading"><div><h2>Database event</h2><p>Ringkasan data yang tersimpan.</p></div></div>
                      <div className="dash-system-metrics">
                        <Metric label="Event tersimpan" value={health.metrics.total_events} note="Total pada database" />
                        <Metric label="Alert tersimpan" value={health.metrics.total_alerts} note="Event bertipe alert" />
                        <Metric label="Batch diterima" value={health.metrics.total_batches} note="Batch event unik" />
                      </div>
                    </section>
                  )}
                </div>
              )}
            </>
          )}
        </div>

        <footer className="dash-footer">
          <span>TrustWall Network Security</span>
          <span>Monitoring pasif · Tidak ada automatic blocking</span>
        </footer>
      </main>
    </div>
  )
}
