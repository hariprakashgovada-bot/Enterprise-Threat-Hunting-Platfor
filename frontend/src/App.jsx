import { useEffect, useState } from 'react'
import './App.css'

const API = 'http://127.0.0.1:8081'

function App() {
  const [events, setEvents] = useState([])
  const [alerts, setAlerts] = useState([])
  const [correlations, setCorrelations] = useState([])
  const [findings, setFindings] = useState([])
  const [mitreMappings, setMitreMappings] = useState([])
  const [selectedEvent, setSelectedEvent] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [lastUpdated, setLastUpdated] = useState(null)

  async function fetchDashboardData() {
    try {
      const endpoints = [
        '/api/events',
        '/api/alerts',
        '/api/correlations',
        '/api/threat-hunting/findings',
        '/api/mitre-mappings',
      ]

      const responses = await Promise.all(
        endpoints.map((endpoint) => fetch(`${API}${endpoint}`))
      )

      if (responses.some((response) => !response.ok)) {
        throw new Error('Backend API error')
      }

      const [
        eventData,
        alertData,
        correlationData,
        findingData,
        mitreData,
      ] = await Promise.all(
        responses.map((response) => response.json())
      )

      setEvents(eventData.events || [])
      setAlerts(alertData.alerts || [])
      setCorrelations(correlationData.correlations || [])
      setFindings(findingData.findings || [])
      setMitreMappings(mitreData.mitre_mappings || [])
      setLastUpdated(new Date())
      setError('')
    } catch (err) {
      console.error(err)
      setError(
        'Cannot connect to the backend. Check FastAPI on port 8081.'
      )
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchDashboardData()
    const interval = setInterval(fetchDashboardData, 10000)
    return () => clearInterval(interval)
  }, [])

  const highAlerts = alerts.filter(
    (a) => a.severity?.toLowerCase() === 'high'
  ).length

  const mediumAlerts = alerts.filter(
    (a) => a.severity?.toLowerCase() === 'medium'
  ).length

  const techniqueIds = [
    ...new Set([
      ...mitreMappings.map((m) => m.technique_id),
      ...findings.map((f) => f.mitre_technique),
    ].filter(Boolean)),
  ]

  // Evidence associated with the selected event.
  const selectedAlerts = selectedEvent
    ? alerts.filter((a) => a.event_id === selectedEvent.event_id)
    : []

  const selectedFindings = selectedEvent
    ? findings.filter((f) => f.event_id === selectedEvent.event_id)
    : []

  const selectedTechniqueIds = [
    ...new Set([
      ...selectedAlerts.map((a) => a.mitre_technique_id),
      ...selectedFindings.map((f) => f.mitre_technique),
      selectedEvent?.mitre_technique_id,
    ].filter(Boolean)),
  ]

  const metrics = [
    {
      title: 'Security Events',
      value: events.length,
      icon: '◈',
      color: 'blue',
      description: 'Total events received',
    },
    {
      title: 'Threat Alerts',
      value: alerts.length,
      icon: '⚠',
      color: 'red',
      description: `${highAlerts} high severity`,
    },
    {
      title: 'Attack Correlations',
      value: correlations.length,
      icon: '⌘',
      color: 'purple',
      description: 'Correlated alert groups',
    },
    {
      title: 'Hunting Findings',
      value: findings.length,
      icon: '◉',
      color: 'green',
      description: `${mediumAlerts} medium severity alerts`,
    },
  ]

  function severityClass(severity) {
    return `severity ${String(severity || 'unknown').toLowerCase()}`
  }

  function getTechniqueName(id) {
    const mapping = mitreMappings.find(
      (m) => m.technique_id === id
    )

    if (mapping?.technique_name) return mapping.technique_name
    if (id === 'T1033') return 'System Owner/User Discovery'
    return 'Technique details unavailable'
  }

  function getTechniqueTactic(id) {
    const mapping = mitreMappings.find(
      (m) => m.technique_id === id
    )

    if (mapping?.tactic) return mapping.tactic

    const tacticFallbacks = {
      'T1059.001': 'Execution',
      'T1562.001': 'Defense Evasion',
      'T1087': 'Discovery',
      'T1082': 'Discovery',
      'T1033': 'Discovery',
    }

    return tacticFallbacks[id] || 'Not supplied'
  }

  function getAlertTime(alert) {
    if (!alert?.timestamp) return 'Time unavailable'

    const date = new Date(alert.timestamp)

    return Number.isNaN(date.getTime())
      ? 'Time unavailable'
      : date.toLocaleString()
  }

  function displayValue(value) {
    if (value === null || value === undefined || value === '') {
      return 'Not available'
    }

    if (typeof value === 'object') {
      return JSON.stringify(value, null, 2)
    }

    return String(value)
  }

  return (
    <div className="dashboard">

      {/* SIDEBAR */}
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>
          <div>
            <h2>THREAT<span>HUNT</span></h2>
            <p>SECURITY OPERATIONS</p>
          </div>
        </div>

        <div className="nav-label">MAIN MENU</div>

        <nav className="navigation">
          <a href="#overview" className="nav-item active">
            <span>▦</span> Overview
          </a>
          <a href="#events" className="nav-item">
            <span>◈</span> Security Events
          </a>
          <a href="#alerts" className="nav-item">
            <span>⚠</span> Threat Alerts
          </a>
          <a href="#correlations" className="nav-item">
            <span>⌘</span> Attack Correlations
          </a>
          <a href="#mitre" className="nav-item">
            <span>◉</span> MITRE ATT&CK
          </a>
          <a href="#hunting" className="nav-item">
            <span>⌕</span> Threat Hunting
          </a>
          <a href="#investigation" className="nav-item">
            <span>⇢</span> Attack Investigation
          </a>
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot"></span>
            <div>
              <strong>Monitoring Active</strong>
              <small>Backend connection status</small>
            </div>
          </div>
          <p className="sidebar-version">
            ENTERPRISE SOC PLATFORM v0.1
          </p>
        </div>
      </aside>

      <main className="main-content">

        {/* HEADER */}
        <header className="topbar">
          <div>
            <p className="breadcrumb">
              Security Operations / Overview
            </p>
            <h1>Security Dashboard</h1>
          </div>

          <div className="topbar-right">
            <div className="live-indicator">
              <span className="status-dot"></span>
              LIVE MONITORING
            </div>
            <button
              className="refresh-button"
              onClick={fetchDashboardData}
            >
              ↻ Refresh
            </button>
          </div>
        </header>

        {error && (
          <div className="error-banner">
            <strong>Backend connection issue:</strong> {error}
          </div>
        )}

        {/* OVERVIEW */}
        <section className="welcome-section" id="overview">
          <div>
            <h2>Security Overview</h2>
            <p>
              Monitor events, threats, and suspicious activities
              across your environment.
            </p>
          </div>
          <div className="updated-time">
            Last updated:{' '}
            {lastUpdated
              ? lastUpdated.toLocaleTimeString()
              : 'Waiting...'}
          </div>
        </section>

        {/* METRICS */}
        <section className="metrics-grid">
          {metrics.map((metric) => (
            <div className="metric-card" key={metric.title}>
              <div className={`metric-icon ${metric.color}`}>
                {metric.icon}
              </div>
              <p className="metric-title">{metric.title}</p>
              <h2>{loading ? '...' : metric.value}</h2>
              <p className="metric-description">
                {metric.description}
              </p>
            </div>
          ))}
        </section>

        {/* MITRE ATT&CK */}
        <section className="panel events-panel" id="mitre">
          <div className="panel-header">
            <div>
              <h3>MITRE ATT&CK Technique Mapping</h3>
              <p>
                Techniques identified by detection and hunting engines
              </p>
            </div>
            <span className="panel-count">
              {techniqueIds.length} Techniques
            </span>
          </div>

          {techniqueIds.length === 0 ? (
            <div className="empty-state">
              No MITRE techniques identified yet.
            </div>
          ) : (
            <div className="finding-list">
              {techniqueIds.map((id) => {
                const mapping = mitreMappings.find(
                  (m) => m.technique_id === id
                )

                const relatedMappings = mitreMappings.filter(
                  (m) => m.technique_id === id
                )

                const relatedFindings = findings.filter(
                  (f) => f.mitre_technique === id
                )

                return (
                  <div className="finding-item" key={id}>
                    <div className="finding-indicator purple-indicator" />
                    <div className="finding-info">
                      <strong>{getTechniqueName(id)}</strong>
                      <p>MITRE Technique ID: {id}</p>
                      <small>
                        Tactic: {getTechniqueTactic(id)}
                      </small>
                      <small>
                        Detection mappings: {relatedMappings.length}
                        {' | '}
                        Hunting findings: {relatedFindings.length}
                      </small>
                    </div>
                    <span className="panel-count">{id}</span>
                  </div>
                )
              })}
            </div>
          )}
        </section>

        {/* ATTACK CHAIN INVESTIGATION */}
        <section className="panel investigation-panel" id="investigation">
          <div className="panel-header">
            <div>
              <h3>Attack-Chain Investigation</h3>
              <p>Related alerts grouped by host and user</p>
            </div>
            <span className="panel-count">
              {correlations.length} Correlations
            </span>
          </div>

          {correlations.length === 0 ? (
            <div className="empty-state">
              No correlated activity available.
            </div>
          ) : (
            <div className="investigation-content">
              {correlations.map((correlation, index) => {
                const currentAlert = correlation.current_alert
                const relatedAlerts = correlation.related_alerts || []

                const chainAlerts = [
                  ...relatedAlerts,
                  ...(currentAlert ? [currentAlert] : []),
                ].sort(
                  (a, b) =>
                    new Date(a.timestamp) - new Date(b.timestamp)
                )

                const chainEventIds = chainAlerts.map(
                  (a) => a.event_id
                )

                const associatedFindings = findings.filter(
                  (f) => chainEventIds.includes(f.event_id)
                )

                return (
                  <div
                    className="investigation-card"
                    key={`${correlation.hostname}-${index}`}
                  >
                    <div className="investigation-heading">
                      <div>
                        <span className="investigation-label">
                          INVESTIGATION TARGET
                        </span>
                        <h4>{correlation.hostname}</h4>
                        <p>User: {correlation.username}</p>
                      </div>
                      <span className="severity high">
                        CORRELATED ACTIVITY
                      </span>
                    </div>

                    <div className="investigation-stats">
                      <div>
                        <strong>{chainAlerts.length}</strong>
                        <small>Related alerts</small>
                      </div>
                      <div>
                        <strong>
                          {correlation.correlation_window_minutes ?? 'N/A'}
                        </strong>
                        <small>Window (minutes)</small>
                      </div>
                      <div>
                        <strong>{associatedFindings.length}</strong>
                        <small>Hunting findings</small>
                      </div>
                    </div>

                    <h4 className="chain-title">
                      Correlated Alert Timeline
                    </h4>

                    <div className="attack-timeline">
                      {chainAlerts.map((alert, alertIndex) => (
                        <div
                          className="timeline-item"
                          key={alert.alert_id || alertIndex}
                        >
                          <div className="timeline-marker">
                            {alertIndex + 1}
                          </div>
                          <div className="timeline-details">
                            <strong>{alert.rule_name}</strong>
                            <p>Event: {alert.event_id}</p>
                            <p>Process: {alert.process_name}</p>
                            <small>{getAlertTime(alert)}</small>
                            <div>
                              <span className={severityClass(alert.severity)}>
                                {alert.severity}
                              </span>
                              <span className="technique-tag">
                                {alert.mitre_technique_id || 'No MITRE ID'}
                              </span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>

                    <div className="investigation-evidence">
                      <h4>MITRE ATT&CK Evidence</h4>
                      <p>
                        Technique:{' '}
                        {currentAlert?.mitre_technique_id || 'Not mapped'}
                      </p>
                      <p>
                        Tactic: {currentAlert?.mitre_tactic || 'Not supplied'}
                      </p>
                    </div>

                    <div className="investigation-evidence">
                      <h4>Associated Hunting Findings</h4>
                      {associatedFindings.length === 0 ? (
                        <p>No associated hunting findings.</p>
                      ) : (
                        associatedFindings.map((finding) => (
                          <p key={finding.finding_id}>
                            <strong>{finding.rule_id}</strong>
                            {' — '}
                            {finding.rule_name}
                            {' · '}
                            {finding.severity}
                          </p>
                        ))
                      )}
                    </div>

                    <div className="correlation-note">
                      <strong>Correlation evidence:</strong>{' '}
                      {correlation.description}
                      <p>
                        Correlation indicates related activity,
                        not proof of a successful compromise.
                      </p>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </section>

        {/* ALERTS AND SEVERITY */}
        <section className="content-grid">
          <div className="panel" id="alerts">
            <div className="panel-header">
              <div>
                <h3>Recent Threat Alerts</h3>
                <p>Detection engine generated alerts</p>
              </div>
              <span className="panel-count">{alerts.length} Alerts</span>
            </div>

            {alerts.length === 0 ? (
              <div className="empty-state">
                No threat alerts available yet.
              </div>
            ) : (
              <div className="table-container">
                <table>
                  <thead>
                    <tr>
                      <th>RULE</th>
                      <th>HOSTNAME</th>
                      <th>SEVERITY</th>
                      <th>MITRE ID</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alerts.slice(-8).reverse().map((alert, index) => (
                      <tr key={alert.alert_id || index}>
                        <td>{alert.rule_name || 'Unknown rule'}</td>
                        <td>{alert.hostname || 'Unknown'}</td>
                        <td>
                          <span className={severityClass(alert.severity)}>
                            {alert.severity}
                          </span>
                        </td>
                        <td>{alert.mitre_technique_id || 'N/A'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="panel severity-panel">
            <div className="panel-header">
              <div>
                <h3>Threat Severity</h3>
                <p>Alert severity distribution</p>
              </div>
            </div>

            <div className="severity-summary">
              <div className="severity-row">
                <span className="severity high">HIGH</span>
                <strong>{highAlerts}</strong>
              </div>
              <div className="severity-bar">
                <div
                  className="bar-fill high-fill"
                  style={{
                    width: `${
                      alerts.length
                        ? (highAlerts / alerts.length) * 100
                        : 0
                    }%`,
                  }}
                />
              </div>

              <div className="severity-row">
                <span className="severity medium">MEDIUM</span>
                <strong>{mediumAlerts}</strong>
              </div>
              <div className="severity-bar">
                <div
                  className="bar-fill medium-fill"
                  style={{
                    width: `${
                      alerts.length
                        ? (mediumAlerts / alerts.length) * 100
                        : 0
                    }%`,
                  }}
                />
              </div>
            </div>
          </div>
        </section>

        {/* HUNTING AND CORRELATIONS */}
        <section className="content-grid lower-grid">
          <div className="panel" id="hunting">
            <div className="panel-header">
              <div>
                <h3>Threat Hunting Findings</h3>
                <p>Suspicious activity identified by hunting rules</p>
              </div>
              <span className="panel-count">{findings.length} Findings</span>
            </div>

            {findings.length === 0 ? (
              <div className="empty-state">
                No hunting findings available yet.
              </div>
            ) : (
              <div className="finding-list">
                {findings.slice(-8).reverse().map((finding, index) => (
                  <div
                    className="finding-item"
                    key={finding.finding_id || index}
                  >
                    <div className="finding-indicator" />
                    <div className="finding-info">
                      <strong>{finding.rule_name}</strong>
                      <p>{finding.hostname} · {finding.event_id}</p>
                      <small>
                        MITRE: {finding.mitre_technique || 'N/A'}
                      </small>
                    </div>
                    <span className={severityClass(finding.severity)}>
                      {finding.severity}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="panel" id="correlations">
            <div className="panel-header">
              <div>
                <h3>Attack Correlations</h3>
                <p>Related security alerts</p>
              </div>
              <span className="panel-count">
                {correlations.length} Groups
              </span>
            </div>

            {correlations.length === 0 ? (
              <div className="empty-state">
                No attack correlations available yet.
              </div>
            ) : (
              <div className="finding-list">
                {correlations.slice(-5).reverse().map((c, index) => (
                  <div
                    className="finding-item"
                    key={`${c.hostname}-${index}`}
                  >
                    <div className="finding-indicator purple-indicator" />
                    <div className="finding-info">
                      <strong>{c.hostname}</strong>
                      <p>{c.username}</p>
                      <small>
                        {c.related_alerts?.length || 0} related alerts
                      </small>
                    </div>
                    <span className="severity medium">CORRELATED</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>

        {/* SECURITY EVENTS */}
        <section className="panel events-panel" id="events">
          <div className="panel-header">
            <div>
              <h3>Recent Security Events</h3>
              <p>
                Select an event to investigate its evidence
              </p>
            </div>
            <span className="panel-count">
              {events.length} Events
            </span>
          </div>

          {events.length === 0 ? (
            <div className="empty-state">
              No security events received yet.
            </div>
          ) : (
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>EVENT ID</th>
                    <th>HOSTNAME</th>
                    <th>USERNAME</th>
                    <th>PROCESS</th>
                    <th>EVENT TYPE</th>
                    <th>ACTION</th>
                  </tr>
                </thead>
                <tbody>
                  {events.slice(-8).reverse().map((event, index) => (
                    <tr
                      key={event.event_id || index}
                      className={
                        selectedEvent?.event_id === event.event_id
                          ? 'selected-event-row'
                          : ''
                      }
                    >
                      <td>{event.event_id}</td>
                      <td>{event.hostname || 'N/A'}</td>
                      <td>{event.username || 'N/A'}</td>
                      <td>{event.process_name || 'N/A'}</td>
                      <td>{event.event_type || 'N/A'}</td>
                      <td>
                        <button
                          className="investigate-button"
                          onClick={() => setSelectedEvent(event)}
                        >
                          Investigate
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* EVENT INVESTIGATION DETAILS */}
        {selectedEvent && (
          <section className="panel event-investigation-panel">
            <div className="panel-header">
              <div>
                <h3>Event-Level Investigation</h3>
                <p>
                  Evidence and related security findings for{' '}
                  {selectedEvent.event_id}
                </p>
              </div>

              <button
                className="close-investigation-button"
                onClick={() => setSelectedEvent(null)}
              >
                Close ×
              </button>
            </div>

            <div className="event-investigation-content">

              <div className="event-detail-heading">
                <div>
                  <span className="investigation-label">
                    SELECTED SECURITY EVENT
                  </span>
                  <h2>{selectedEvent.event_id}</h2>
                  <p>{selectedEvent.description || 'No description supplied'}</p>
                </div>

                <span className={severityClass(selectedEvent.severity)}>
                  {selectedEvent.severity || 'Unknown'}
                </span>
              </div>

              <h4 className="chain-title">Event Details</h4>

              <div className="event-detail-grid">
                {[
                  ['Hostname', selectedEvent.hostname],
                  ['Username', selectedEvent.username],
                  ['Event Type', selectedEvent.event_type],
                  ['Process Name', selectedEvent.process_name],
                  ['Parent Process', selectedEvent.parent_process_name],
                  ['Timestamp', selectedEvent.timestamp],
                  ['Source', selectedEvent.source],
                  ['Process Path', selectedEvent.process_path],
                  ['Command Line', selectedEvent.command_line],
                  ['Source IP', selectedEvent.source_ip],
                  ['Destination IP', selectedEvent.destination_ip],
                  ['Destination Port', selectedEvent.destination_port],
                  ['Protocol', selectedEvent.protocol],
                  ['Event Code', selectedEvent.event_code],
                ].map(([label, value]) => (
                  <div className="event-detail-item" key={label}>
                    <small>{label}</small>
                    <strong>{displayValue(value)}</strong>
                  </div>
                ))}
              </div>

              <h4 className="chain-title">
                Related Detection Alerts ({selectedAlerts.length})
              </h4>

              {selectedAlerts.length === 0 ? (
                <div className="empty-state">
                  No detection alerts associated with this event.
                </div>
              ) : (
                <div className="finding-list">
                  {selectedAlerts.map((alert) => (
                    <div className="finding-item" key={alert.alert_id}>
                      <div className="finding-indicator" />
                      <div className="finding-info">
                        <strong>{alert.rule_name}</strong>
                        <p>{alert.alert_id}</p>
                        <small>
                          MITRE: {alert.mitre_technique_id || 'N/A'}
                        </small>
                      </div>
                      <span className={severityClass(alert.severity)}>
                        {alert.severity}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              <h4 className="chain-title">
                Related Hunting Findings ({selectedFindings.length})
              </h4>

              {selectedFindings.length === 0 ? (
                <div className="empty-state">
                  No hunting findings associated with this event.
                </div>
              ) : (
                <div className="finding-list">
                  {selectedFindings.map((finding) => (
                    <div className="finding-item" key={finding.finding_id}>
                      <div className="finding-indicator purple-indicator" />
                      <div className="finding-info">
                        <strong>{finding.rule_name}</strong>
                        <p>{finding.rule_id}</p>
                        <small>
                          Matched indicators:{' '}
                          {finding.matched_indicators?.join(', ') || 'N/A'}
                        </small>
                      </div>
                      <span className={severityClass(finding.severity)}>
                        {finding.severity}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              <h4 className="chain-title">
                MITRE ATT&CK Techniques
              </h4>

              {selectedTechniqueIds.length === 0 ? (
                <div className="empty-state">
                  No MITRE techniques associated with this event.
                </div>
              ) : (
                <div className="event-technique-list">
                  {selectedTechniqueIds.map((id) => (
                    <div className="event-technique-card" key={id}>
                      <strong>{getTechniqueName(id)}</strong>
                      <span>{id}</span>
                    </div>
                  ))}
                </div>
              )}

              <div className="correlation-note">
                <strong>Investigation note:</strong>
                {' '}This panel displays evidence associated with the
                selected event using its event ID. An alert or finding
                being absent does not mean the event is malicious or safe.
              </div>
            </div>
          </section>
        )}

        {/* FOOTER */}
        <footer className="dashboard-footer">
          <span>
            Enterprise Threat Hunting and Attack-Chain Detection Platform
          </span>
          <span>Powered by FastAPI · React · MITRE ATT&CK</span>
        </footer>

      </main>
    </div>
  )
}

export default App