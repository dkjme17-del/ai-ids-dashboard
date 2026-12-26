import { Sparkline } from "./Primitives";

export default function StatsStrip({ stats, threatRate, trafficSpark, history }) {
  const cards = [
    {
      label: "PAQUETS ANALYSÉS",
      value: stats.total,
      color: "#00c8ff",
      spark: trafficSpark,
    },
    {
      label: "MENACES DÉTECTÉES",
      value: stats.threats,
      color: "#ff4d4d",
      spark: history.DoS.map((v, i) => v + (history.Probe[i] || 0)),
    },
    {
      label: "TAUX DE MENACE",
      value: `${threatRate}%`,
      color: "#ff9900",
      spark: trafficSpark.map((v) => v * 0.3),
    },
    {
      label: "ACTIONS AUTO",
      value: stats.blocked,
      color: "#cc44ff",
      spark: history.DoS.map((v, i) => v + (history.R2L[i] || 0)),
    },
    {
      label: "ACTIONS RÉSOLUES",
      value: stats.resolved,
      color: "#00e5a0",
      spark: trafficSpark.map((_, i) => (i % 3 === 0 ? 2 : 0)),
    },
  ];

  return (
    <section className="stats-grid" aria-label="Indicateurs temps réel">
      {cards.map(({ label, value, color, spark }) => (
        <div key={label} className="stat-card">
          <div>
            <div className="stat-label">{label}</div>
            <div className="stat-value" style={{ color }}>
              {value}
            </div>
          </div>
          <Sparkline data={spark.length ? spark : [0, 0]} color={color} />
        </div>
      ))}
    </section>
  );
}
