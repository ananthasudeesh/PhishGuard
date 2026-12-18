import { ShieldAlert, Crosshair, ExternalLink, ClipboardList } from 'lucide-react'
import './ThreatClassification.css'

export default function ThreatClassification({ classification }) {
  if (!classification) return null

  const techniques = classification.mitre_techniques || []
  const recommendations = classification.recommendations || []

  const category = classification.category || 'unclassified'
  const label = classification.label || 'Not Classified'

  return (
    <section className="tc-panel">
      <div className="tc-heading">
        <ShieldAlert size={24} />
        <div>
          <span className="tc-kicker">
            SOC THREAT ASSESSMENT
          </span>
          <h3>Incident Classification</h3>
        </div>
      </div>

      <div className={`tc-category tc-${category}`}>
        <span>Incident category</span>
        <strong>{label}</strong>
      </div>

      <div className="tc-section-heading">
        <Crosshair size={18} />
        <h4>MITRE ATT&CK Mapping</h4>
      </div>

      {techniques.length === 0 ? (
        <div className="tc-empty">
          No supported ATT&CK technique mapping available.
        </div>
      ) : (
        <div className="tc-techniques">
          {techniques.map(technique => (
            <article
              className="tc-technique"
              key={technique.technique_id}
            >
              <div className="tc-technique-top">
                <span className="tc-id">
                  {technique.technique_id}
                </span>
                <span className="tc-assessment">
                  Potential technique
                </span>
              </div>

              <h4>{technique.name}</h4>

              <p>
                {technique.tactic} · {technique.tactic_id}
              </p>

              <span className="tc-evidence-label">
                Supporting indicators
              </span>

              <div className="tc-evidence">
                {(technique.evidence_signal_ids || []).map(id => (
                  <code key={id}>{id}</code>
                ))}
              </div>

              <a
                href={`https://attack.mitre.org/techniques/${technique.technique_id.replace('.', '/')}/`}
                target="_blank"
                rel="noopener noreferrer"
              >
                MITRE ATT&CK reference
                <ExternalLink size={13} />
              </a>
            </article>
          ))}
        </div>
      )}

      {recommendations.length > 0 && (
        <div className="tc-recommendations">
          <div className="tc-section-heading">
            <ClipboardList size={18} />
            <h4>SOC Investigation Recommendations</h4>
          </div>

          <ul>
            {recommendations.map((item, index) => (
              <li key={index}>{item}</li>
            ))}
          </ul>
        </div>
      )}

      <p className="tc-disclaimer">
        Technique mappings represent potential behavior,
        not confirmed attacker execution or compromise.
      </p>
    </section>
  )
}
