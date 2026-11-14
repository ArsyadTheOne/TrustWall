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