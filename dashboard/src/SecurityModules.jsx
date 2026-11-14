import { useMemo, useState } from 'react'
import {
  Activity, AlertTriangle, ArrowDownLeft, ArrowRight, ArrowUpRight,
  BrainCircuit, CheckCircle2, CircleDot, Clock3, Database, FileSearch,
  Monitor, Network, Radar, RefreshCw, Search, ShieldAlert, ShieldCheck,
  Sparkles, Target, Wifi,
} from 'lucide-react'

function formatNumber(value) {
  return new Intl.NumberFormat('id-ID').format(Number(value) || 0)
}

function formatBytes(value) {
  let amount = Number(value) || 0
  if (amount < 1024) return `${formatNumber(amount)} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  amount /= 1024
  let unit = 0
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024
    unit += 1
  }
  return `${new Intl.NumberFormat('id-ID', { maximumFractionDigits: 2 }).format(amount)} ${units[unit]}`
}

function formatTime(value) {
  if (!value) return 'Waktu tidak tersedia'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Waktu tidak valid'
  return new Intl.DateTimeFormat('id-ID', {
    day: '2-digit', month: 'short', year: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  }).format(date)
}

function severityLabel(value) {
  const key = String(value ?? 'unclassified').toLowerCase()
  const labels = {
    critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low',
    informational: 'Informational', unclassified: 'Unclassified',
  }
  return labels[key] || labels.unclassified
}

function SeverityBadge({ severity = 'unclassified' }) {
  const key = String(severity ?? 'unclassified').toLowerCase()
  return <span className={`security-severity ${key}`}><i />{severityLabel(key)}</span>
}

function MetricCard({ label, value, note, icon: Icon = Activity, tone = 'cyan' }) {
  return (
    <article className={`security-metric ${tone}`}>
      <div className="security-metric-top">
        <span>{label}</span>
        <span className="security-metric-icon"><Icon size={17} /></span>
      </div>
      <strong>{value}</strong>
      <small>{note}</small>
    </article>
  )
}

function Panel({ title, description, action, children, className = '' }) {
  return (
    <section className={`security-panel ${className}`}>
      <div className="security-panel-heading">
        <div><h2>{title}</h2>{description && <p>{description}</p>}</div>
        {action}
      </div>
      {children}
    </section>
  )
}

function EmptyPanel({ title, description }) {
  return (
    <div className="security-empty">
      <FileSearch size={25} />
      <strong>{title}</strong>
      <p>{description}</p>
    </div>
  )
}

export function TrafficMonitoringPage({ data, hours, onHoursChange }) {
  const summary = data?.summary || {}
  const timeline = data?.timeline || []
  const maxEvents = Math.max(1, ...timeline.map((item) => Number(item.event_count) || 0))
  const protocols = data?.protocol_distribution || []
  const ports = data?.top_destination_ports || []
  const maxProtocol = Math.max(1, ...protocols.map((item) => Number(item.total) || 0))

  return (
    <div className="security-page-stack">
      <div className="security-toolbar">
        <div><span className="security-live-indicator"><i /> DATA DARI EVENT TERSIMPAN</span><p>Ringkasan volume event dan flow dari sensor Suricata.</p></div>
        <label className="security-select-label">Rentang waktu
          <select value={hours} onChange={(event) => onHoursChange(Number(event.target.value))}>
            <option value={1}>1 jam</option><option value={6}>6 jam</option>
            <option value={24}>24 jam</option><option value={72}>3 hari</option>
            <option value={168}>7 hari</option>
          </select>
        </label>
      </div>

      <div className="security-metric-grid">
        <MetricCard label="Total event" value={formatNumber(summary.total_events)} note={`Dalam ${hours} jam terakhir`} icon={Activity} />
        <MetricCard label="Flow events" value={formatNumber(summary.flow_events)} note="Event bertipe flow" icon={Network} tone="blue" />
        <MetricCard label="Observed flow data" value={formatBytes(summary.total_observed_flow_bytes)} note="Bytes dari field flow Suricata" icon={Database} tone="cyan" />
        <MetricCard label="Packets" value={formatNumber((summary.packets_to_server || 0) + (summary.packets_to_client || 0))} note={`${formatNumber(summary.packets_to_server)} to server · ${formatNumber(summary.packets_to_client)} to client`} icon={Wifi} tone="green" />
      </div>

      <Panel title="Aktivitas jaringan per jam" description="Jumlah event yang diterima dan byte flow yang tercatat pada setiap jam.">
        {timeline.length && Number(summary.total_events) > 0 ? (
          <div className="traffic-chart-wrap">
            <div className="traffic-chart">
              {timeline.map((item) => {
                const height = Math.max(3, (Number(item.event_count) || 0) / maxEvents * 100)
                const label = item.hour?.slice(11, 16) || '--:--'
                return (
                  <div className="traffic-chart-column" key={item.hour} title={`${label}: ${formatNumber(item.event_count)} event · ${formatBytes(item.observed_flow_bytes)}`}>
                    <div className="traffic-chart-bar-track"><span style={{ height: `${height}%` }} /></div>
                    <small>{label.slice(0, 2)}</small>
                  </div>
                )
              })}
            </div>
            <div className="traffic-chart-legend"><span><i /> Event per jam</span><span>Label waktu menggunakan UTC</span></div>
          </div>
        ) : <EmptyPanel title="Belum ada data trafik" description="Belum ada event pada rentang waktu yang dipilih." />}
      </Panel>

      <div className="security-two-column">
        <Panel title="Distribusi protokol" description="Protokol yang tercatat pada event dalam rentang waktu terpilih.">
          {protocols.length ? <div className="security-bar-list">
            {protocols.map((item) => (
              <div className="security-bar-row" key={item.protocol}>
                <div><span>{item.protocol}</span><strong>{formatNumber(item.total)}</strong></div>
                <div className="security-bar-track"><span style={{ width: `${(Number(item.total) || 0) / maxProtocol * 100}%` }} /></div>
              </div>
            ))}
          </div> : <EmptyPanel title="Belum ada protokol" description="Data protokol akan muncul setelah sensor menerima event." />}
        </Panel>
        <Panel title="Port tujuan teratas" description="Port tujuan dari event flow yang tercatat.">
          {ports.length ? <div className="security-rank-list">
            {ports.map((item, index) => (
              <div className="security-rank-row" key={item.dest_port}>
                <span className="security-rank-number">{String(index + 1).padStart(2, '0')}</span>
                <strong>{item.dest_port}</strong>
                <span>{formatNumber(item.total)} flow</span>
              </div>
            ))}
          </div> : <EmptyPanel title="Belum ada port" description="Informasi port tersedia jika event flow memuat port tujuan." />}
        </Panel>
      </div>
      <p className="security-data-note"><CircleDot size={14} /> {data?.measurement_note || 'Metrik dihitung dari event yang tersedia.'}</p>
    </div>
  )
}

export function ThreatSummaryPage({ summary, onNavigate }) {
  const distribution = summary?.severity_distribution || []
  const categories = summary?.top_categories || []
  const workflow = summary?.workflow_distribution || []
  const total = Math.max(1, Number(summary?.total_alerts) || 0)
  const maxCategory = Math.max(1, ...categories.map((item) => Number(item.total) || 0))
  const bySeverity = Object.fromEntries(distribution.map((item) => [item.severity, item.total]))

  return (
    <div className="security-page-stack">
      <div className="security-toolbar">
        <div><span className="security-live-indicator"><i /> SURICATA ALERT INTELLIGENCE</span><p>Ringkasan berdasarkan severity dan kategori alert yang tersimpan.</p></div>
        <button className="security-action-button" onClick={() => onNavigate('alerts')}>Kelola alert <ArrowRight size={15} /></button>
      </div>
      <div className="security-metric-grid five">
        <MetricCard label="Total alerts" value={formatNumber(summary?.total_alerts)} note="Seluruh alert tersimpan" icon={ShieldAlert} tone="red" />
        <MetricCard label="24 jam terakhir" value={formatNumber(summary?.alerts_last_24h)} note="Alert terbaru" icon={Clock3} tone="blue" />
        <MetricCard label="Critical" value={formatNumber(bySeverity.critical)} note="Severity critical" icon={AlertTriangle} tone="red" />
        <MetricCard label="High" value={formatNumber(bySeverity.high)} note="Severity high" icon={Target} tone="orange" />
        <MetricCard label="Medium" value={formatNumber(bySeverity.medium)} note="Severity medium" icon={Radar} tone="yellow" />
      </div>
      <div className="security-two-column">
        <Panel title="Distribusi severity" description="Jumlah alert berdasarkan nilai severity pada data sumber.">
          <div className="threat-severity-list">
            {distribution.map((item) => (
              <div className="threat-severity-row" key={item.severity}>
                <div><SeverityBadge severity={item.severity} /><strong>{formatNumber(item.total)}</strong></div>
                <div className={`threat-severity-track ${item.severity}`}><span style={{ width: `${Number(item.total) / total * 100}%` }} /></div>
              </div>
            ))}
          </div>
        </Panel>
        <Panel title="Status penanganan" description="Status triase alert oleh administrator.">
          <div className="workflow-summary-list">
            {workflow.map((item) => (
              <div className="workflow-summary-row" key={item.status}>
                <span className={`workflow-status-dot ${item.status}`} />
                <span>{item.status.replace('_', ' ').replace(/\b\w/g, (char) => char.toUpperCase())}</span>
                <strong>{formatNumber(item.total)}</strong>
              </div>
            ))}
          </div>
        </Panel>
      </div>
      <Panel title="Kategori alert teratas" description="Kategori mengikuti field alert.category dari Suricata.">
        {categories.length ? <div className="security-bar-list category-bars">
          {categories.map((item) => (
            <div className="security-bar-row" key={item.category}>
              <div><span>{item.category}</span><strong>{formatNumber(item.total)}</strong></div>
              <div className="security-bar-track"><span style={{ width: `${Number(item.total) / maxCategory * 100}%` }} /></div>
            </div>
          ))}
        </div> : <EmptyPanel title="Belum ada kategori" description="Kategori akan muncul setelah alert diterima." />}
      </Panel>
      <div className="security-page-actions">
        <button className="security-action-button" onClick={() => onNavigate('top-ips')}>Lihat IP sumber teratas <ArrowRight size={15} /></button>
        <button className="security-action-button secondary" onClick={() => onNavigate('investigation')}>Investigasi alert <FileSearch size={15} /></button>
      </div>
    </div>
  )
}

export function TopSourceIPsPage({ items = [], onInvestigate }) {
  return (
    <Panel title="IP sumber yang sering muncul pada alert" description="Peringkat ini menunjukkan frekuensi IP sumber pada event alert. Bukan vonis bahwa IP tersebut pasti penyerang.">
      {items.length ? (
        <div className="security-table-wrap">
          <table className="security-table">
            <thead><tr><th>IP sumber</th><th>Jumlah alert</th><th>Tujuan berbeda</th><th>Severity tertinggi</th><th>Terakhir terlihat</th><th /></tr></thead>
            <tbody>{items.map((item) => (
              <tr key={item.src_ip}>
                <td><code>{item.src_ip}</code></td>
                <td><strong>{formatNumber(item.alert_count)}</strong></td>
                <td>{formatNumber(item.unique_destinations)}</td>
                <td><SeverityBadge severity={item.severity} /></td>
                <td>{formatTime(item.last_seen)}</td>
                <td><button className="security-table-action" onClick={() => onInvestigate(item.src_ip)}>Telusuri <ArrowRight size={13} /></button></td>
              </tr>
            ))}</tbody>
          </table>
        </div>
      ) : <EmptyPanel title="Belum ada IP sumber" description="Belum ada alert dengan alamat IP sumber yang dapat dikelompokkan." />}
    </Panel>
  )
}

export function IncidentInvestigationPage({ alerts = [], incident, selectedEventId, initialQuery = '', onSelect, loading, onNavigate }) {
  const [query, setQuery] = useState(initialQuery)
  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase()
    if (!term) return alerts
    return alerts.filter((item) => [item.event_id, item.src_ip, item.dest_ip, item.alert?.signature, item.alert?.category]
      .some((value) => String(value || '').toLowerCase().includes(term)))
  }, [alerts, query])
  const selected = incident?.incident
  const workflow = incident?.workflow || {}

  return (
    <div className="investigation-layout">
      <Panel title="Alert untuk ditinjau" description={`${formatNumber(alerts.length)} alert terakhir`} className="investigation-list-panel">
        <label className="security-search"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Cari signature, IP, atau event ID" /></label>
        <div className="investigation-alert-list">
          {filtered.map((item) => (
            <button key={item.event_id} className={`investigation-alert-item ${selectedEventId === item.event_id ? 'selected' : ''}`} onClick={() => onSelect(item.event_id)}>
              <div><SeverityBadge severity={item.alert?.severity === 0 ? 'critical' : item.alert?.severity === 1 ? 'high' : item.alert?.severity === 2 ? 'medium' : item.alert?.severity === 3 ? 'low' : 'unclassified'} /><small>{formatTime(item.received_at)}</small></div>
              <strong>{item.alert?.signature || 'Signature tidak tersedia'}</strong>
              <span>{item.src_ip || 'IP sumber tidak tersedia'} <b>→</b> {item.dest_ip || 'IP tujuan tidak tersedia'}</span>
              <small className="investigation-item-id">{item.event_id}</small>
            </button>
          ))}
          {!filtered.length && <EmptyPanel title="Alert tidak ditemukan" description="Ubah kata kunci pencarian." />}
        </div>
      </Panel>

      <div className="investigation-detail-column">
        {!selected && !loading ? (
          <Panel title="Detail investigasi"><EmptyPanel title="Pilih alert" description="Pilih alert di sebelah kiri untuk melihat bukti dan event terkait." /></Panel>
        ) : loading ? (
          <Panel title="Detail investigasi"><div className="security-loading"><RefreshCw size={17} className="spinning" /> Mengambil konteks alert...</div></Panel>
        ) : (
          <>
            <Panel title="Detail alert" description={selected?.event_id}>
              <div className="incident-evidence-grid">
                <div><span>Signature</span><strong>{selected?.alert?.signature || 'Tidak tersedia'}</strong></div>
                <div><span>Category</span><strong>{selected?.alert?.category || 'Tidak tersedia'}</strong></div>
                <div><span>Severity</span><SeverityBadge severity={selected?.alert?.severity === 0 ? 'critical' : selected?.alert?.severity === 1 ? 'high' : selected?.alert?.severity === 2 ? 'medium' : selected?.alert?.severity === 3 ? 'low' : 'unclassified'} /></div>
                <div><span>Action</span><strong>{selected?.alert?.action || 'Tidak tersedia'}</strong></div>
                <div><span>Source</span><strong>{selected?.src_ip || '—'}{selected?.src_port ? `:${selected.src_port}` : ''}</strong></div>
                <div><span>Destination</span><strong>{selected?.dest_ip || '—'}{selected?.dest_port ? `:${selected.dest_port}` : ''}</strong></div>
                <div><span>Protocol</span><strong>{selected?.proto || '—'}</strong></div>
                <div><span>Sensor</span><strong>{selected?.sensor_id || '—'}</strong></div>
                <div><span>Received</span><strong>{formatTime(selected?.received_at)}</strong></div>
                <div><span>Workflow</span><strong className={`workflow-inline ${workflow.status || 'new'}`}>{(workflow.status || 'new').replace('_', ' ')}</strong></div>
              </div>
              <div className="incident-detail-actions"><button className="security-action-button" onClick={() => onNavigate('alerts')}>Buka alert management <ArrowRight size={14} /></button></div>
            </Panel>
            <Panel title="Konteks event terkait" description={`Event dengan IP yang sama dalam jendela ±${incident?.context_window_minutes || 15} menit`}>
              {incident?.related_events?.length ? <div className="incident-timeline">
                {incident.related_events.map((item) => (
                  <div className="incident-timeline-item" key={item.event_id}>
                    <span className={`incident-event-dot ${item.event_type === 'alert' ? 'alert' : ''}`} />
                    <div><div><strong>{item.event_type}</strong><small>{formatTime(item.received_at)}</small></div>
                      <p>{item.src_ip || '—'} → {item.dest_ip || '—'} · {item.proto || 'Protocol unknown'}{item.dest_port ? `:${item.dest_port}` : ''}</p>
                      <small>{item.event_id}</small>
                    </div>
                  </div>
                ))}
              </div> : <EmptyPanel title="Tidak ada event terkait" description="Tidak ditemukan event lain dengan IP yang sama pada jendela waktu investigasi." />}
            </Panel>
          </>
        )}
      </div>
    </div>
  )
}

export function NetworkTopologyPage({ data, hours, onHoursChange }) {
  const [searchTerm, setSearchTerm] = useState('')
  const [selectedIp, setSelectedIp] = useState('')

  const nodes = useMemo(() => data?.nodes || [], [data?.nodes])
  const nodeMap = useMemo(() => new Map(nodes.map((node) => [node.ip, node])), [nodes])
  const edges = useMemo(
    () => [...(data?.edges || [])].sort((a, b) => Number(b.event_count || 0) - Number(a.event_count || 0)),
    [data?.edges]
  )
  const filteredEdges = useMemo(() => {
    const query = searchTerm.trim().toLowerCase()
    if (!query) return edges
    return edges.filter((edge) =>
      [edge.source, edge.target, edge.protocol].some((value) => String(value || '').toLowerCase().includes(query))
    )
  }, [edges, searchTerm])
  const visibleEdges = filteredEdges.slice(0, 16)
  const selectedNode = nodeMap.get(selectedIp)
  const selectedConnections = selectedIp
    ? edges.filter((edge) => edge.source === selectedIp || edge.target === selectedIp).slice(0, 6)
    : []

  function endpointCard(ip, direction, count) {
    const isSource = direction === 'source'
    const Icon = isSource ? ArrowUpRight : ArrowDownLeft
    const selected = selectedIp === ip
    return (
      <button
        type="button"
        className={`topology-endpoint-card ${isSource ? 'source' : 'destination'} ${selected ? 'selected' : ''}`}
        onClick={() => setSelectedIp(selected ? '' : ip)}
        aria-pressed={selected}
        title={`Lihat detail endpoint ${ip}`}
      >
        <span className="topology-endpoint-icon"><Monitor size={17} /></span>
        <span className="topology-endpoint-copy">
          <small>{isSource ? 'IP SUMBER' : 'IP TUJUAN'}</small>
          <strong>{ip}</strong>
          <em>{formatNumber(count)} event pada relasi ini</em>
        </span>
        <span className="topology-endpoint-direction"><Icon size={15} /></span>
      </button>
    )
  }

  return (
    <div className="security-page-stack">
      <div className="security-toolbar">
        <div><span className="security-live-indicator"><i /> FLOW-BASED TOPOLOGY</span><p>Ikuti arah komunikasi dari IP sumber menuju IP tujuan. Pilih endpoint untuk melihat detail relasinya.</p></div>
        <label className="security-select-label">Rentang waktu
          <select value={hours} onChange={(event) => onHoursChange(Number(event.target.value))}>
            <option value={1}>1 jam</option><option value={6}>6 jam</option><option value={24}>24 jam</option><option value={72}>3 hari</option><option value={168}>7 hari</option>
          </select>
        </label>
      </div>

      <div className="security-metric-grid three">
        <MetricCard label="Endpoint teramati" value={formatNumber(nodes.length)} note="Alamat IP unik pada flow" icon={Network} />
        <MetricCard label="Relasi flow" value={formatNumber(edges.length)} note="Pasangan IP dan protokol" icon={Activity} tone="blue" />
        <MetricCard label="Rentang data" value={`${hours} jam`} note="Waktu penerimaan event" icon={Clock3} tone="green" />
      </div>

      <Panel title="Peta relasi endpoint" description="Tampilan alur komunikasi yang lebih mudah dibaca. Setiap baris mewakili satu pasangan IP dan protokol.">
        {edges.length ? (
          <div className="topology-explorer">
            <div className="topology-explorer-toolbar">
              <div className="topology-flow-legend">
                <span><i className="source" /> Sumber</span>
                <span><i className="destination" /> Tujuan</span>
                <span><i className="packet" /> Arah aliran data</span>
              </div>
              <label className="topology-search">
                <Search size={15} />
                <input
                  type="search"
                  value={searchTerm}
                  onChange={(event) => setSearchTerm(event.target.value)}
                  placeholder="Cari IP atau protokol..."
                  aria-label="Cari IP endpoint atau protokol"
                />
              </label>
            </div>

            <div className="topology-flow-heading">
              <span>ENDPOINT SUMBER</span>
              <span>ARAH & PROTOKOL</span>
              <span>ENDPOINT TUJUAN</span>
            </div>

            <div className="topology-flow-list">
              {visibleEdges.map((edge, index) => {
                const rowSelected = selectedIp && (selectedIp === edge.source || selectedIp === edge.target)
                return (
                  <article
                    className={`topology-flow-row ${rowSelected ? 'related' : ''}`}
                    key={`${edge.source}-${edge.target}-${edge.protocol}-${index}`}
                  >
                    {endpointCard(edge.source, 'source', edge.event_count)}
                    <div className="topology-flow-bridge">
                      <div className="topology-flow-meta">
                        <strong>{edge.protocol || 'UNKNOWN'}</strong>
                        <small>{formatNumber(edge.event_count)} event</small>
                      </div>
                      <div className="topology-flow-line"><i /></div>
                      <ArrowRight className="topology-flow-arrow" size={17} />
                    </div>
                    {endpointCard(edge.target, 'destination', edge.event_count)}
                  </article>
                )
              })}
            </div>

            {filteredEdges.length === 0 ? (
              <EmptyPanel title="Relasi tidak ditemukan" description="Coba kata kunci IP atau protokol yang berbeda." />
            ) : (
              <div className="topology-list-footer">
                <span>Menampilkan <strong>{formatNumber(visibleEdges.length)}</strong> dari <strong>{formatNumber(filteredEdges.length)}</strong> relasi yang cocok.</span>
                {filteredEdges.length > 16 && <small>Gunakan pencarian untuk mempersempit daftar relasi.</small>}
              </div>
            )}
          </div>
        ) : (
          <EmptyPanel title="Topologi belum tersedia" description="Belum ada event flow dengan pasangan IP sumber dan tujuan pada rentang waktu ini." />
        )}
      </Panel>

      {selectedNode && (
        <Panel
          title="Detail endpoint terpilih"
          description="Ringkasan aktivitas berdasarkan arah flow yang tercatat."
          action={<button type="button" className="topology-clear-selection" onClick={() => setSelectedIp('')}>Tutup detail</button>}
        >
          <div className="topology-inspector">
            <div className="topology-inspector-identity">
              <span className="topology-endpoint-icon large"><Monitor size={21} /></span>
              <div><small>ALAMAT IP</small><strong>{selectedNode.ip}</strong><span>Endpoint teramati pada data flow</span></div>
            </div>
            <div className="topology-inspector-stats">
              <div><small>Event sebagai sumber</small><strong>{formatNumber(selectedNode.events_as_source)}</strong></div>
              <div><small>Event sebagai tujuan</small><strong>{formatNumber(selectedNode.events_as_destination)}</strong></div>
              <div><small>Total event teramati</small><strong>{formatNumber(selectedNode.total_observed_events)}</strong></div>
            </div>
            <div className="topology-related-list">
              <h3>Relasi endpoint</h3>
              {selectedConnections.map((edge, index) => {
                const outgoing = edge.source === selectedIp
                const peer = outgoing ? edge.target : edge.source
                return (
                  <div className="topology-related-row" key={`${peer}-${edge.protocol}-${index}`}>
                    <span className={`topology-related-direction ${outgoing ? 'outgoing' : 'incoming'}`}>
                      {outgoing ? <ArrowUpRight size={14} /> : <ArrowDownLeft size={14} />}
                    </span>
                    <div><strong>{peer}</strong><small>{outgoing ? 'Tujuan komunikasi' : 'Sumber komunikasi'} · {edge.protocol}</small></div>
                    <b>{formatNumber(edge.event_count)} event</b>
                  </div>
                )
              })}
              {!selectedConnections.length && <p className="topology-inspector-empty">Tidak ada relasi lain untuk endpoint ini.</p>}
            </div>
          </div>
        </Panel>
      )}

      <p className="security-data-note"><CircleDot size={14} /> {data?.measurement_note || 'Relasi menunjukkan pasangan IP sumber dan tujuan. Data ini tidak otomatis menunjukkan segmentasi jaringan atau status perangkat.'}</p>
    </div>
  )
}

export function AIThreatAnalysisPage({ status, alerts = [], selectedEventId, onSelectEvent, result, error, loading, onAnalyze }) {
  return (
    <div className="security-page-stack">
      <Panel title="AI analysis engine" description="Integrasi model lokal yang kompatibel dengan API Ollama.">
        <div className={`ai-engine-status ${status?.available ? 'available' : 'unavailable'}`}>
          <div className="ai-engine-icon"><BrainCircuit size={24} /></div>
          <div><strong>{status?.available ? 'Model AI siap digunakan' : 'AI engine belum tersedia'}</strong><p>{status?.message || 'Memeriksa konfigurasi layanan AI.'}</p></div>
          <span className="ai-engine-pill">{status?.available ? 'ONLINE' : 'OFFLINE'}</span>
        </div>
        <div className="ai-engine-meta">
          <div><span>Provider</span><strong>{status?.provider || 'Ollama-compatible'}</strong></div>
          <div><span>Model</span><strong>{status?.model || 'Belum dikonfigurasi'}</strong></div>
          <div><span>Configured</span><strong>{status?.configured ? 'Yes' : 'No'}</strong></div>
        </div>
        {!status?.available && <div className="ai-setup-note"><AlertTriangle size={17} /><p>Untuk mengaktifkan analisis AI, siapkan Ollama pada host yang dapat dijangkau Backend. Atur <code>TRUSTWALL_AI_BASE_URL</code> dan <code>TRUSTWALL_AI_MODEL</code> pada konfigurasi environment. TrustWall tidak akan menampilkan hasil AI palsu saat model belum tersedia.</p></div>}
      </Panel>

      <Panel title="Analisis alert" description="Pilih satu alert untuk meminta ringkasan dan saran triase dari model AI.">
        <div className="ai-analysis-controls">
          <label>Alert sumber
            <select value={selectedEventId} onChange={(event) => onSelectEvent(event.target.value)}>
              <option value="">Pilih alert</option>
              {alerts.map((item) => <option key={item.event_id} value={item.event_id}>{item.alert?.signature || item.event_id} · {item.event_id.slice(0, 18)}</option>)}
            </select>
          </label>
          <button className="security-action-button" disabled={!status?.available || !selectedEventId || loading} onClick={onAnalyze}>
            {loading ? <RefreshCw size={15} className="spinning" /> : <Sparkles size={15} />}
            {loading ? 'Menganalisis...' : 'Jalankan analisis'}
          </button>
        </div>
        {error && <div className="security-inline-error"><AlertTriangle size={16} />{error}</div>}
        {result ? <div className="ai-analysis-result">
          <div className="ai-result-heading"><span><CheckCircle2 size={16} /> Hasil analisis</span><small>{result.model} · {formatTime(result.generated_at)}</small></div>
          <div className="ai-result-content">{result.analysis}</div>
          <p className="security-data-note"><ShieldCheck size={14} /> {result.disclaimer}</p>
        </div> : !error && <EmptyPanel title="Belum ada hasil analisis" description={status?.available ? 'Pilih alert lalu jalankan analisis.' : 'Hasil analisis akan tersedia setelah model AI berhasil dihubungkan.'} />}
      </Panel>
    </div>
  )
}

export function AICommanderPage({
  status, alerts = [], selectedEventId, onSelectEvent, result, error,
  loading, onInvestigate, onRefresh,
}) {
  const agent = status?.network_agent || {}
  const ai = status?.ai_commander || {}
  const activity = status?.activity_24h || {}
  const commander = result?.commander

  return (
    <div className="security-page-stack commander-page">
      <section className="commander-hero">
        <div className="commander-hero-copy">
          <span className="commander-eyebrow"><ShieldCheck size={14} /> TRUSTWALL SECURITY COMMAND</span>
          <h2>AI Commander</h2>
          <p>AI Commander mengoordinasikan Network Agent, menggabungkan evidence, dan menjalankan investigasi pasif bertahap. Analis tetap menyetujui tindakan operasional.</p>
          <div className="commander-hero-meta">
            <span><i className={agent.status === 'online' ? 'online' : 'offline'} /> Network Agent {agent.status === 'online' ? 'online' : 'perlu pemeriksaan'}</span>
            <span><i className={ai.available ? 'online' : 'offline'} /> Qwen {ai.available ? 'tersedia' : 'tidak tersedia'}</span>
          </div>
        </div>
        <div className="commander-emblem"><ShieldCheck size={54} strokeWidth={1.35} /><span>COMMAND</span></div>
      </section>

      <div className="commander-status-grid">
        <article className="commander-status-card">
          <div className="commander-status-icon agent"><Network size={19} /></div>
          <div><small>FIELD UNIT</small><strong>Network Agent</strong><span className={agent.status === 'online' ? 'commander-good' : 'commander-warn'}>{agent.status === 'online' ? 'Operational' : 'Degraded / unknown'}</span></div>
          <div className="commander-status-detail"><span>Collector: {agent.collector_service || 'unknown'}</span><span>Suricata: {agent.suricata_service || 'unknown'}</span><span>Checkpoint: {agent.checkpoint || 'unknown'}</span></div>
        </article>
        <article className="commander-status-card">
          <div className="commander-status-icon ai"><BrainCircuit size={19} /></div>
          <div><small>COMMAND UNIT</small><strong>Qwen AI</strong><span className={ai.available ? 'commander-good' : 'commander-warn'}>{ai.available ? 'Ready' : 'Unavailable'}</span></div>
          <div className="commander-status-detail"><span>Runtime: {ai.provider || 'Ollama'}</span><span>Model: {ai.model || 'Not configured'}</span><span>{ai.message || 'Status belum tersedia.'}</span></div>
        </article>
        <article className="commander-status-card compact">
          <div className="commander-status-icon activity"><Activity size={19} /></div>
          <div><small>LIVE TELEMETRY · 24H</small><strong>{formatNumber(activity.live_events)} events</strong><span>{formatNumber(activity.live_alerts)} alerts · {formatNumber(activity.sensors)} sensors</span></div>
          <div className="commander-status-detail"><span>Event terakhir: {agent.last_event ? formatTime(agent.last_event.received_at) : 'Belum ada event LIVE'}</span><span>Sensor: {agent.last_event?.sensor_id || 'Belum teridentifikasi'}</span></div>
        </article>
      </div>

      <Panel
        title="Investigation tasking"
        description="Pilih alert untuk menjalankan misi investigasi terawasi: menerima laporan Network Agent, mengorelasikan event, menyusun triase, lalu menunggu tinjauan analis."
        action={<button className="security-action-button secondary" type="button" onClick={onRefresh}><RefreshCw size={14} /> Refresh</button>}
      >
        <div className="commander-tasking">
          <label>Alert yang akan diinvestigasi
            <select value={selectedEventId} onChange={(event) => onSelectEvent(event.target.value)}>
              <option value="">Pilih alert</option>
              {alerts.map((item) => (
                <option key={item.event_id} value={item.event_id}>
                  {item.alert?.signature || 'Alert tanpa signature'} · {item.src_ip || 'IP tidak tersedia'} · {item.event_id.slice(0, 14)}
                </option>
              ))}
            </select>
          </label>
          <button className="security-action-button commander-run" type="button" disabled={!ai.available || !selectedEventId || loading} onClick={onInvestigate}>
            {loading ? <RefreshCw size={15} className="spinning" /> : <Sparkles size={15} />}
            {loading ? 'Commander menjalankan misi...' : 'Jalankan investigasi terawasi'}
          </button>
        </div>
        {!alerts.length && <EmptyPanel title="Belum ada alert untuk ditugaskan" description="Alert yang diterima dari sensor akan muncul di daftar ini." />}
        {!ai.available && <div className="ai-setup-note"><AlertTriangle size={17} /><p>AI Commander memerlukan Ollama dan model yang dikonfigurasi. Status Network Agent tetap dapat dipantau meskipun AI belum tersedia.</p></div>}
        {error && <div className="security-inline-error"><AlertTriangle size={16} />{error}</div>}
      </Panel>

      {commander && (
        <Panel title="Commander assessment" description="Hasil triase berbasis bukti. Prioritas merupakan saran antrean, bukan kesimpulan bahwa serangan telah terkonfirmasi.">
          <div className="commander-result-top">
            <div className={'commander-priority ' + String(commander.priority || 'P4').toLowerCase()}>{commander.priority || 'P4'}</div>
            <div><strong>{commander.summary}</strong><span>Confidence: {commander.confidence || 'low'} · Mode: {result.mode === 'ai' ? 'AI response validated' : 'Evidence-only fallback'}</span></div>
          </div>
          <div className="commander-result-grid">
            <div><h3><FileSearch size={15} /> Observations</h3><ul>{(commander.observations || []).map((item, index) => <li key={index}>{item}</li>)}</ul></div>
            <div><h3><ShieldCheck size={15} /> Verification steps</h3><ul>{(commander.verification_steps || []).map((item, index) => <li key={index}>{item}</li>)}</ul></div>
          </div>
          <div className="commander-evidence-strip">
            <span>{formatNumber(result.evidence?.related_event_count)} related events · ±15 minutes</span>
            <span>Model: {result.model}</span>
            <span>{formatTime(result.generated_at)}</span>
          </div>
          <p className="security-data-note"><ShieldCheck size={14} /> {result.disclaimer}</p>
        </Panel>
      )}

      {result?.mission && (
        <Panel title="Supervised investigation mission" description="Commander mengoordinasikan pemeriksaan read-only. Setiap tindakan operasional tetap menunggu persetujuan analis.">
          <div className="commander-mission-banner">
            <div><small>MISSION STATUS</small><strong>{result.mission.status === 'awaiting_human_review' ? 'Menunggu tinjauan analis' : result.mission.status}</strong></div>
            <div><small>FIELD AGENT</small><strong>{result.mission.field_agent}</strong></div>
            <div><small>COORDINATOR</small><strong>{result.mission.coordinator}</strong></div>
            <span className="commander-readonly-tag">READ ONLY · NO NETWORK ACTION</span>
          </div>
          <div className="commander-mission-steps">
            {(result.mission.steps || []).map((step, index) => (
              <article className={'commander-mission-step ' + (step.status || 'pending')} key={step.id || index}>
                <span className="commander-mission-index">{String(index + 1).padStart(2, '0')}</span>
                <div><strong>{step.label}</strong><p>{step.detail}</p></div>
                <em>{step.status === 'completed' ? 'SELESAI' : step.status === 'fallback' ? 'FALLBACK' : step.status === 'awaiting_review' ? 'TINJAU' : 'MENUNGGU'}</em>
              </article>
            ))}
          </div>
          <p className="security-data-note"><ShieldCheck size={14} /> Network Agent hanya mengumpulkan telemetri. Commander tidak menjalankan shell, memblokir IP, atau mengubah firewall.</p>
        </Panel>
      )}

      <div className="commander-safety-note">
        <ShieldCheck size={17} />
        <div><strong>Human-in-the-loop protection</strong><p>Network Agent mengumpulkan dan mengirim telemetri. AI Commander menganalisis bukti dan menyarankan verifikasi. Ia tidak menjalankan perintah shell, memblokir IP, atau mengubah firewall. Persetujuan analis tetap wajib untuk tindakan operasional.</p></div>
      </div>
    </div>
  )
}

function AlertWorkflowCard({ item, onSave, saving }) {
  const [status, setStatus] = useState(item.workflow_status || 'new')
  const [assignedTo, setAssignedTo] = useState(item.assigned_to || '')
  const [notes, setNotes] = useState(item.workflow_notes || '')

  return (
    <details className="alert-workflow-card">
      <summary>
        <div className="alert-workflow-summary-main">
          <SeverityBadge severity={item.alert?.severity === 0 ? 'critical' : item.alert?.severity === 1 ? 'high' : item.alert?.severity === 2 ? 'medium' : item.alert?.severity === 3 ? 'low' : 'unclassified'} />
          <strong>{item.alert?.signature || 'Signature tidak tersedia'}</strong>
          <small>{item.src_ip || '—'} → {item.dest_ip || '—'}</small>
        </div>
        <span className={`workflow-inline ${item.workflow_status || 'new'}`}>{(item.workflow_status || 'new').replace('_', ' ')}</span>
        <small>{formatTime(item.received_at)}</small>
      </summary>
      <form className="alert-workflow-form" onSubmit={(event) => { event.preventDefault(); onSave(item.event_id, { status, assigned_to: assignedTo, notes }) }}>
        <label>Status penanganan
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            <option value="new">New</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option>
          </select>
        </label>
        <label>Ditugaskan kepada
          <input value={assignedTo} onChange={(event) => setAssignedTo(event.target.value)} maxLength={128} placeholder="Username analis" />
        </label>
        <label className="alert-notes-field">Catatan analis
          <textarea value={notes} onChange={(event) => setNotes(event.target.value)} maxLength={2000} rows={2} placeholder="Catatan verifikasi dan tindak lanjut..." />
        </label>
        <div className="alert-workflow-actions">
          <small>{item.event_id}</small>
          <button className="security-action-button" type="submit" disabled={saving}>{saving ? 'Menyimpan...' : 'Simpan perubahan'}</button>
        </div>
      </form>
    </details>
  )
}

export function AlertManagementPage({ alerts = [], pagination, pageOffset = 0, onPageChange, filters, onApplyFilters, onSaveWorkflow, savingEventId }) {
  return (
    <div className="security-page-stack">
      <div className="security-alert-management-intro"><ShieldCheck size={18} /><div><strong>Alert workflow</strong><p>Perubahan status dan catatan tersimpan sebagai metadata triase. Event Suricata asli tidak diubah.</p></div></div>
      <Panel title="Daftar alert" description={`${formatNumber(pagination?.total)} alert sesuai filter`}>
        <form className="alert-management-filters" onSubmit={(event) => {
          event.preventDefault()
          const values = new FormData(event.currentTarget)
          onApplyFilters({
            q: String(values.get('q') || '').trim(),
            workflow_status: String(values.get('workflow_status') || ''),
            severity: String(values.get('severity') || ''),
          })
        }}>
          <label><span>Cari alert</span><div className="security-search"><Search size={15} /><input name="q" defaultValue={filters.q} placeholder="Signature, IP, atau event ID" /></div></label>
          <label><span>Status penanganan</span><select name="workflow_status" defaultValue={filters.workflow_status}>
            <option value="">Semua status</option><option value="new">New</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option>
          </select></label>
          <label><span>Severity</span><select name="severity" defaultValue={filters.severity}>
            <option value="">Semua severity</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option>
          </select></label>
          <button className="security-action-button" type="submit">Terapkan filter</button>
        </form>
        <div className="alert-workflow-list">
          {alerts.map((item) => <AlertWorkflowCard key={`${item.event_id}-${item.workflow_updated_at || 'new'}`} item={item} onSave={onSaveWorkflow} saving={savingEventId === item.event_id} />)}
          {!alerts.length && <EmptyPanel title="Tidak ada alert" description="Tidak ada alert yang cocok dengan filter saat ini." />}
        </div>
        <div className="security-pagination">
          <span>Menampilkan {formatNumber(alerts.length)} dari {formatNumber(pagination?.total)} alert</span>
          <div>
            <button type="button" disabled={pageOffset <= 0} onClick={() => onPageChange(Math.max(0, pageOffset - (pagination?.limit || 20)))}>Sebelumnya</button>
            <button type="button" disabled={pageOffset + (pagination?.limit || 20) >= (pagination?.total || 0)} onClick={() => onPageChange(pageOffset + (pagination?.limit || 20))}>Berikutnya</button>
          </div>
        </div>
      </Panel>
    </div>
  )
}
