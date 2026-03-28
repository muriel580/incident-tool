import React, { useEffect, useMemo, useRef, useState } from "react";

/* ===================== Types ===================== */

type Criticite = "faible" | "moyenne" | "elevee" | "critique";
type Acteur = "client" | "prestataire" | "expert";
type EventType =
  | "detection"
  | "isolement"
  | "arret"
  | "redemarrage"
  | "scan"
  | "suppression"
  | "changement_mdp"
  | "restauration"
  | "contact"
  | "analyse"
  | "autre";

type IncidentInfo = {
  client: string;
  dateIntervention: string;
  heureArrivee: string;
  contactPrincipal: string;
  donneurOrdre:
    | ""
    | "entreprise"
    | "csirt"
    | "assureur"
    | "autorite"
    | "prestataire"
    | "autre";
  donneurOrdreAutre: string;
  modeDetection: string;
  modeDetectionAutre: string;
  typeIncident: string;
  typeIncidentAutre: string;
  symptomeInitial: string;
  perimetrePresume: string;
  criticite: Criticite;
};

type TimelineEvent = {
  id: string;
  heure: string;
  acteur: Acteur;
  type: EventType;
  systeme: string;
  action: string;
  resultat: string;
  preuve: string;
};

type EtatInitial = {
  systemesTouches: string;
  comptesSuspects: string;
  propagationSuspectee: string;
  sauvegardesDisponibles: string;
  logsDisponibles: string;
  machinesModifieesAvantArrivee: string;
  risquesImmediats: string;
};

type ExpertAction = {
  id: string;
  heure: string;
  objectif: string;
  action: string;
  systeme: string;
  resultat: string;
};

type Synthese = {
  hypothesePrincipale: string;
  perimetreImpacte: string;
  actionsUrgentes: string;
  recommandationsImmediates: string;
  graviteFinale: Criticite;
};

type IncidentPayload = {
  incident: IncidentInfo;
  timeline: TimelineEvent[];
  etatInitial: EtatInitial;
  expertActions: ExpertAction[];
  synthese: Synthese;
  savedAt: string;
};

type DossierIndexItem = {
  id: string;
  client: string;
  dateIntervention: string;
  criticite: Criticite;
  updatedAt: string;
};

/* ===================== Constantes ===================== */

const STORAGE_INDEX_KEY = "incident_secure_index_v1";
const STORAGE_DOC_PREFIX = "incident_secure_doc_";

const EVENT_TYPE_LABELS: Record<EventType, string> = {
  detection: "Détection",
  isolement: "Isolement",
  arret: "Arrêt machine",
  redemarrage: "Redémarrage",
  scan: "Scan",
  suppression: "Suppression",
  changement_mdp: "Changement mot de passe",
  restauration: "Restauration",
  contact: "Contact / escalade",
  analyse: "Analyse",
  autre: "Autre",
};

const QUICK_EVENT_PRESETS: Array<{
  label: string;
  type: EventType;
  action: string;
  acteur?: Acteur;
}> = [
  {
    label: "Alerte reçue",
    type: "detection",
    action: "Alerte ou signalement reçu",
    acteur: "client",
  },
  {
    label: "Demande rançon",
    type: "detection",
    action: "Message de rançon constaté",
    acteur: "client",
  },
  {
    label: "Machine isolée",
    type: "isolement",
    action: "Machine déconnectée du réseau",
    acteur: "client",
  },
  {
    label: "Compte bloqué",
    type: "changement_mdp",
    action: "Compte bloqué ou mot de passe changé",
    acteur: "client",
  },
  {
    label: "Prestataire contacté",
    type: "contact",
    action: "Prestataire / support contacté",
    acteur: "prestataire",
  },
  {
    label: "Première analyse",
    type: "analyse",
    action: "Première analyse de la situation",
    acteur: "expert",
  },
];

const DETECTION_OPTIONS = [
  "Alerte EDR / antivirus",
  "Appel utilisateur",
  "Anomalie métier constatée",
  "Message de rançon",
  "Prestataire / infogérant",
  "Supervision / SOC",
  "Outil de sauvegarde",
  "Suspicion phishing / compromission mail",
  "Contrôle interne / audit",
  "Autre",
];

const TYPE_INCIDENT_OPTIONS = [
  "Ransomware",
  "Phishing / compromission mail",
  "Compromission de compte",
  "Exfiltration de données",
  "Malware",
  "Mouvement latéral suspect",
  "Déni de service",
  "Fraude / BEC",
  "Activité anormale à qualifier",
  "Autre",
];

const DONNEUR_ORDRE_OPTIONS = [
  { value: "entreprise", label: "Entreprise" },
  { value: "csirt", label: "CSIRT" },
  { value: "assureur", label: "Assureur" },
  { value: "autorite", label: "Autorité" },
  { value: "prestataire", label: "Prestataire / infogérant" },
  { value: "autre", label: "Autre" },
] as const;

/* ===================== Init ===================== */

const initialIncident = (): IncidentInfo => ({
  client: "",
  dateIntervention: new Date().toISOString().slice(0, 10),
  heureArrivee: new Date().toLocaleTimeString("fr-FR", {
    hour: "2-digit",
    minute: "2-digit",
  }),
  contactPrincipal: "",
  donneurOrdre: "",
  donneurOrdreAutre: "",
  modeDetection: "",
  modeDetectionAutre: "",
  typeIncident: "",
  typeIncidentAutre: "",
  symptomeInitial: "",
  perimetrePresume: "",
  criticite: "moyenne",
});

const initialEtat = (): EtatInitial => ({
  systemesTouches: "",
  comptesSuspects: "",
  propagationSuspectee: "",
  sauvegardesDisponibles: "",
  logsDisponibles: "",
  machinesModifieesAvantArrivee: "",
  risquesImmediats: "",
});

const initialSynthese = (): Synthese => ({
  hypothesePrincipale: "",
  perimetreImpacte: "",
  actionsUrgentes: "",
  recommandationsImmediates: "",
  graviteFinale: "moyenne",
});

/* ===================== Helpers ===================== */

function uid(prefix = "id"): string {
  return `${prefix}-${Date.now().toString(36)}-${Math.random()
    .toString(36)
    .slice(2, 8)}`;
}

function nowHHMM(): string {
  return new Date().toLocaleTimeString("fr-FR", {
    hour: "2-digit",
    minute: "2-digit",
  });
}

function escapeHTML(value: string): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function sortByHour<T extends { heure: string }>(items: T[]): T[] {
  return [...items].sort((a, b) => a.heure.localeCompare(b.heure));
}

function downloadFile(filename: string, content: BlobPart, mime: string) {
  const blob = new Blob([content], { type: mime });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

function donneurOrdreLabel(incident: IncidentInfo): string {
  switch (incident.donneurOrdre) {
    case "entreprise":
      return "Entreprise";
    case "csirt":
      return "CSIRT";
    case "assureur":
      return "Assureur";
    case "autorite":
      return "Autorité";
    case "prestataire":
      return "Prestataire / infogérant";
    case "autre":
      return incident.donneurOrdreAutre || "Autre";
    default:
      return "—";
  }
}

function modeDetectionLabel(incident: IncidentInfo): string {
  if (incident.modeDetection === "Autre")
    return incident.modeDetectionAutre || "Autre";
  return incident.modeDetection || "—";
}

function typeIncidentLabel(incident: IncidentInfo): string {
  if (incident.typeIncident === "Autre")
    return incident.typeIncidentAutre || "Autre";
  return incident.typeIncident || "—";
}

function dossierStorageKey(id: string): string {
  return `${STORAGE_DOC_PREFIX}${id}`;
}

function loadIndex(): DossierIndexItem[] {
  try {
    const raw = localStorage.getItem(STORAGE_INDEX_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveIndex(index: DossierIndexItem[]) {
  localStorage.setItem(STORAGE_INDEX_KEY, JSON.stringify(index));
}

function upsertIndexItem(item: DossierIndexItem) {
  const current = loadIndex();
  const next = current.some((x) => x.id === item.id)
    ? current.map((x) => (x.id === item.id ? item : x))
    : [item, ...current];
  next.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  saveIndex(next);
}

function removeIndexItem(id: string) {
  const current = loadIndex();
  saveIndex(current.filter((x) => x.id !== id));
}

function buildIndexItem(
  id: string,
  payload: IncidentPayload
): DossierIndexItem {
  return {
    id,
    client: payload.incident.client || "(Client non renseigné)",
    dateIntervention: payload.incident.dateIntervention || "",
    criticite: payload.incident.criticite || "moyenne",
    updatedAt: new Date().toISOString(),
  };
}

/* ===================== Crypto ===================== */

async function deriveKey(
  password: string,
  salt: Uint8Array
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return await window.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 150000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function encryptData(data: IncidentPayload, password: string) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);

  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    enc.encode(JSON.stringify(data))
  );

  return {
    version: 1,
    salt: Array.from(salt),
    iv: Array.from(iv),
    data: Array.from(new Uint8Array(encrypted)),
  };
}

async function decryptData(
  encrypted: any,
  password: string
): Promise<IncidentPayload> {
  const key = await deriveKey(password, new Uint8Array(encrypted.salt));
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: new Uint8Array(encrypted.iv) },
    key,
    new Uint8Array(encrypted.data)
  );
  return JSON.parse(new TextDecoder().decode(decrypted));
}

/* ===================== Export HTML ===================== */

function generateHTMLReport(payload: IncidentPayload): string {
  const { incident, timeline, etatInitial, expertActions, synthese, savedAt } =
    payload;

  const timelineRows = sortByHour(timeline)
    .map(
      (e) => `
      <tr>
        <td>${escapeHTML(e.heure)}</td>
        <td>${escapeHTML(e.acteur)}</td>
        <td>${escapeHTML(EVENT_TYPE_LABELS[e.type])}</td>
        <td>${escapeHTML(e.systeme)}</td>
        <td>${escapeHTML(e.action)}</td>
        <td>${escapeHTML(e.resultat)}</td>
        <td>${escapeHTML(e.preuve)}</td>
      </tr>`
    )
    .join("");

  const expertRows = sortByHour(expertActions)
    .map(
      (a) => `
      <tr>
        <td>${escapeHTML(a.heure)}</td>
        <td>${escapeHTML(a.objectif)}</td>
        <td>${escapeHTML(a.systeme)}</td>
        <td>${escapeHTML(a.action)}</td>
        <td>${escapeHTML(a.resultat)}</td>
      </tr>`
    )
    .join("");

  return `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="UTF-8" />
<title>Compte rendu intervention - ${escapeHTML(
    incident.client || "Incident"
  )}</title>
<style>
body{font-family:Arial,sans-serif;margin:0;color:#111827;background:#fff}
.header{background:#0f172a;color:#fff;padding:32px}
.header h1{margin:0 0 8px 0;font-size:28px}
.header p{margin:4px 0;color:#cbd5e1}
.section{padding:24px 32px;border-bottom:1px solid #e5e7eb}
.section h2{margin:0 0 16px 0;font-size:18px}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:16px}
.card{background:#f8fafc;border:1px solid #e5e7eb;border-radius:8px;padding:12px}
.label{font-size:11px;color:#6b7280;text-transform:uppercase;margin-bottom:4px}
.value{white-space:pre-wrap;font-weight:600}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{border:1px solid #e5e7eb;padding:8px;vertical-align:top;text-align:left}
th{background:#f3f4f6}
.footer{padding:20px 32px;font-size:12px;color:#6b7280}
</style>
</head>
<body>
<div class="header">
  <h1>Compte rendu d'intervention incident / suspicion</h1>
  <p><strong>Client :</strong> ${escapeHTML(incident.client || "—")}</p>
  <p><strong>Date :</strong> ${escapeHTML(
    incident.dateIntervention || "—"
  )} &nbsp; <strong>Heure d'arrivée :</strong> ${escapeHTML(
    incident.heureArrivee || "—"
  )}</p>
</div>

<div class="section">
  <h2>Fiche d'intervention</h2>
  <div class="grid">
    <div class="card"><div class="label">Contact principal</div><div class="value">${escapeHTML(
      incident.contactPrincipal || "—"
    )}</div></div>
    <div class="card"><div class="label">Donneur d’ordre</div><div class="value">${escapeHTML(
      donneurOrdreLabel(incident)
    )}</div></div>
    <div class="card"><div class="label">Mode de détection</div><div class="value">${escapeHTML(
      modeDetectionLabel(incident)
    )}</div></div>
    <div class="card"><div class="label">Type d’incident suspecté</div><div class="value">${escapeHTML(
      typeIncidentLabel(incident)
    )}</div></div>
    <div class="card"><div class="label">Symptôme initial</div><div class="value">${escapeHTML(
      incident.symptomeInitial || "—"
    )}</div></div>
    <div class="card"><div class="label">Périmètre présumé</div><div class="value">${escapeHTML(
      incident.perimetrePresume || "—"
    )}</div></div>
    <div class="card"><div class="label">Criticité initiale</div><div class="value">${escapeHTML(
      incident.criticite
    )}</div></div>
  </div>
</div>

<div class="section">
  <h2>État à l'arrivée</h2>
  <div class="grid">
    <div class="card"><div class="label">Systèmes touchés</div><div class="value">${escapeHTML(
      etatInitial.systemesTouches || "—"
    )}</div></div>
    <div class="card"><div class="label">Comptes suspects</div><div class="value">${escapeHTML(
      etatInitial.comptesSuspects || "—"
    )}</div></div>
    <div class="card"><div class="label">Propagation suspectée</div><div class="value">${escapeHTML(
      etatInitial.propagationSuspectee || "—"
    )}</div></div>
    <div class="card"><div class="label">Sauvegardes disponibles</div><div class="value">${escapeHTML(
      etatInitial.sauvegardesDisponibles || "—"
    )}</div></div>
    <div class="card"><div class="label">Logs disponibles</div><div class="value">${escapeHTML(
      etatInitial.logsDisponibles || "—"
    )}</div></div>
    <div class="card"><div class="label">Machines modifiées avant arrivée</div><div class="value">${escapeHTML(
      etatInitial.machinesModifieesAvantArrivee || "—"
    )}</div></div>
    <div class="card"><div class="label">Risques immédiats</div><div class="value">${escapeHTML(
      etatInitial.risquesImmediats || "—"
    )}</div></div>
  </div>
</div>

<div class="section">
  <h2>Chronologie des événements</h2>
  <table>
    <thead>
      <tr>
        <th>Heure</th>
        <th>Acteur</th>
        <th>Type</th>
        <th>Système</th>
        <th>Action</th>
        <th>Résultat</th>
        <th>Preuve</th>
      </tr>
    </thead>
    <tbody>${
      timelineRows || `<tr><td colspan="7">Aucun événement saisi</td></tr>`
    }</tbody>
  </table>
</div>

<div class="section">
  <h2>Actions de l'expert</h2>
  <table>
    <thead>
      <tr>
        <th>Heure</th>
        <th>Objectif</th>
        <th>Système</th>
        <th>Action</th>
        <th>Résultat</th>
      </tr>
    </thead>
    <tbody>${
      expertRows || `<tr><td colspan="5">Aucune action expert saisie</td></tr>`
    }</tbody>
  </table>
</div>

<div class="section">
  <h2>Synthèse rapide</h2>
  <div class="grid">
    <div class="card"><div class="label">Hypothèse principale</div><div class="value">${escapeHTML(
      synthese.hypothesePrincipale || "—"
    )}</div></div>
    <div class="card"><div class="label">Périmètre impacté</div><div class="value">${escapeHTML(
      synthese.perimetreImpacte || "—"
    )}</div></div>
    <div class="card"><div class="label">Actions urgentes</div><div class="value">${escapeHTML(
      synthese.actionsUrgentes || "—"
    )}</div></div>
    <div class="card"><div class="label">Recommandations immédiates</div><div class="value">${escapeHTML(
      synthese.recommandationsImmediates || "—"
    )}</div></div>
    <div class="card"><div class="label">Gravité finale</div><div class="value">${escapeHTML(
      synthese.graviteFinale
    )}</div></div>
  </div>
</div>

<div class="footer">Document généré le ${escapeHTML(
    new Date(savedAt).toLocaleString("fr-FR")
  )}</div>
</body>
</html>`;
}

/* ===================== UI ===================== */

const styles: Record<string, React.CSSProperties> = {
  app: {
    minHeight: "100vh",
    background: "#0f172a",
    color: "#e5e7eb",
    fontFamily: "Arial, sans-serif",
  },
  shell: {
    maxWidth: 1180,
    margin: "0 auto",
    padding: 20,
  },
  topbar: {
    display: "flex",
    justifyContent: "space-between",
    alignItems: "center",
    gap: 12,
    marginBottom: 16,
    flexWrap: "wrap",
  },
  title: {
    fontSize: 28,
    fontWeight: 700,
    margin: 0,
  },
  muted: {
    color: "#94a3b8",
    fontSize: 12,
  },
  grid2: {
    display: "grid",
    gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
    gap: 12,
  },
  card: {
    background: "#111827",
    border: "1px solid #334155",
    borderRadius: 10,
    padding: 16,
    marginBottom: 14,
  },
  h2: {
    margin: "0 0 12px 0",
    fontSize: 18,
  },
  input: {
    width: "100%",
    padding: "9px 10px",
    borderRadius: 8,
    border: "1px solid #475569",
    background: "#0b1220",
    color: "#e5e7eb",
    fontSize: 14,
    boxSizing: "border-box",
  },
  textarea: {
    width: "100%",
    padding: "9px 10px",
    borderRadius: 8,
    border: "1px solid #475569",
    background: "#0b1220",
    color: "#e5e7eb",
    fontSize: 14,
    boxSizing: "border-box",
    resize: "vertical",
    minHeight: 78,
  },
  label: {
    display: "block",
    fontSize: 12,
    color: "#cbd5e1",
    marginBottom: 6,
    fontWeight: 600,
  },
  row: {
    display: "flex",
    gap: 8,
    alignItems: "center",
    flexWrap: "wrap",
  },
  btn: {
    padding: "9px 12px",
    borderRadius: 8,
    border: "none",
    cursor: "pointer",
    fontWeight: 600,
  },
  btnPrimary: {
    background: "#22c55e",
    color: "#052e16",
  },
  btnSecondary: {
    background: "#38bdf8",
    color: "#082f49",
  },
  btnGhost: {
    background: "#1e293b",
    color: "#e5e7eb",
  },
  btnDanger: {
    background: "#ef4444",
    color: "#fff",
  },
  smallBtn: {
    padding: "6px 10px",
    borderRadius: 8,
    border: "none",
    cursor: "pointer",
    background: "#1e293b",
    color: "#e5e7eb",
    fontSize: 12,
  },
  eventBox: {
    background: "#0b1220",
    border: "1px solid #334155",
    borderRadius: 10,
    padding: 12,
    marginBottom: 10,
  },
  badge: {
    display: "inline-block",
    padding: "4px 8px",
    borderRadius: 999,
    background: "#1e293b",
    fontSize: 12,
    color: "#cbd5e1",
  },
  dossierItem: {
    background: "#0b1220",
    border: "1px solid #334155",
    borderRadius: 10,
    padding: 12,
    marginTop: 10,
  },
};

function Field({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label style={styles.label}>{label}</label>
      {children}
    </div>
  );
}

/* ===================== App ===================== */

export default function App() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [password, setPassword] = useState("");
  const [sessionUnlocked, setSessionUnlocked] = useState(false);
  const [statusMsg, setStatusMsg] = useState("");

  const [dossiers, setDossiers] = useState<DossierIndexItem[]>([]);
  const [currentDossierId, setCurrentDossierId] = useState<string | null>(null);

  const [incident, setIncident] = useState<IncidentInfo>(initialIncident());
  const [timeline, setTimeline] = useState<TimelineEvent[]>([]);
  const [etatInitial, setEtatInitial] = useState<EtatInitial>(initialEtat());
  const [expertActions, setExpertActions] = useState<ExpertAction[]>([]);
  const [synthese, setSynthese] = useState<Synthese>(initialSynthese());

  const payload: IncidentPayload = useMemo(
    () => ({
      incident,
      timeline: sortByHour(timeline),
      etatInitial,
      expertActions: sortByHour(expertActions),
      synthese,
      savedAt: new Date().toISOString(),
    }),
    [incident, timeline, etatInitial, expertActions, synthese]
  );

  useEffect(() => {
    setDossiers(loadIndex());
  }, []);

  const refreshIndex = () => setDossiers(loadIndex());

  const clearMessage = () => setTimeout(() => setStatusMsg(""), 2500);

  const resetWorkingState = () => {
    setIncident(initialIncident());
    setTimeline([]);
    setEtatInitial(initialEtat());
    setExpertActions([]);
    setSynthese(initialSynthese());
  };

  const handleNewMission = () => {
    if (!password.trim()) {
      setStatusMsg("Saisis d'abord un mot de passe de session.");
      clearMessage();
      return;
    }
    resetWorkingState();
    setCurrentDossierId(uid("dossier"));
    setSessionUnlocked(true);
    setStatusMsg("Nouveau dossier ouvert.");
    clearMessage();
  };

  const handleSave = async () => {
    if (!password.trim()) {
      setStatusMsg("Mot de passe requis.");
      clearMessage();
      return;
    }
    if (!currentDossierId) {
      setStatusMsg("Aucun dossier actif.");
      clearMessage();
      return;
    }

    try {
      const encrypted = await encryptData(payload, password);
      localStorage.setItem(
        dossierStorageKey(currentDossierId),
        JSON.stringify(encrypted)
      );

      const indexItem = buildIndexItem(currentDossierId, payload);
      upsertIndexItem(indexItem);
      refreshIndex();

      setStatusMsg("Dossier sauvegardé.");
      clearMessage();
    } catch {
      setStatusMsg("Erreur lors de la sauvegarde.");
      clearMessage();
    }
  };

  const handleOpenDossier = async (id: string) => {
    if (!password.trim()) {
      setStatusMsg("Mot de passe requis.");
      clearMessage();
      return;
    }
    try {
      const raw = localStorage.getItem(dossierStorageKey(id));
      if (!raw) {
        setStatusMsg("Dossier introuvable.");
        clearMessage();
        return;
      }
      const decrypted = await decryptData(JSON.parse(raw), password);
      setCurrentDossierId(id);
      setIncident(decrypted.incident);
      setTimeline(decrypted.timeline || []);
      setEtatInitial(decrypted.etatInitial || initialEtat());
      setExpertActions(decrypted.expertActions || []);
      setSynthese(decrypted.synthese || initialSynthese());
      setSessionUnlocked(true);
      setStatusMsg("Dossier chargé.");
      clearMessage();
    } catch {
      setStatusMsg("Mot de passe incorrect ou dossier corrompu.");
      clearMessage();
    }
  };

  const handleDeleteDossier = (id: string) => {
    localStorage.removeItem(dossierStorageKey(id));
    removeIndexItem(id);
    refreshIndex();

    if (currentDossierId === id) {
      setCurrentDossierId(null);
      resetWorkingState();
      setSessionUnlocked(false);
    }

    setStatusMsg("Dossier supprimé.");
    clearMessage();
  };

  const handleLock = () => {
    setSessionUnlocked(false);
    setCurrentDossierId(null);
    resetWorkingState();
    setStatusMsg("Retour à la liste des dossiers.");
    clearMessage();
  };

  const handleDeleteAllLocal = () => {
    const index = loadIndex();
    index.forEach((item) =>
      localStorage.removeItem(dossierStorageKey(item.id))
    );
    localStorage.removeItem(STORAGE_INDEX_KEY);
    refreshIndex();
    setCurrentDossierId(null);
    resetWorkingState();
    setSessionUnlocked(false);
    setStatusMsg("Tous les dossiers locaux ont été supprimés.");
    clearMessage();
  };

  const handleExportEncrypted = async () => {
    if (!password.trim()) {
      setStatusMsg("Mot de passe requis.");
      clearMessage();
      return;
    }
    const encrypted = await encryptData(payload, password);
    const filename = `${incident.client || "incident"}-${
      incident.dateIntervention || "dossier"
    }.json`.replace(/[^\w.-]+/g, "_");
    downloadFile(
      filename,
      JSON.stringify(encrypted, null, 2),
      "application/json"
    );
    setStatusMsg("Export chiffré généré.");
    clearMessage();
  };

  const handleImportEncryptedFile = async (file: File) => {
    if (!password.trim()) {
      setStatusMsg("Saisis d'abord le mot de passe.");
      clearMessage();
      return;
    }
    try {
      const text = await file.text();
      const decrypted = await decryptData(JSON.parse(text), password);
      const newId = uid("dossier");

      setCurrentDossierId(newId);
      setIncident(decrypted.incident);
      setTimeline(decrypted.timeline || []);
      setEtatInitial(decrypted.etatInitial || initialEtat());
      setExpertActions(decrypted.expertActions || []);
      setSynthese(decrypted.synthese || initialSynthese());
      setSessionUnlocked(true);

      const encrypted = await encryptData(decrypted, password);
      localStorage.setItem(dossierStorageKey(newId), JSON.stringify(encrypted));
      upsertIndexItem(buildIndexItem(newId, decrypted));
      refreshIndex();

      setStatusMsg("Fichier chiffré importé comme nouveau dossier.");
      clearMessage();
    } catch {
      setStatusMsg(
        "Import impossible : mot de passe incorrect ou fichier invalide."
      );
      clearMessage();
    }
  };

  const handleExportHTML = () => {
    const html = generateHTMLReport(payload);
    const filename = `compte-rendu-${
      incident.client || "incident"
    }.html`.replace(/[^\w.-]+/g, "_");
    downloadFile(filename, html, "text/html;charset=utf-8");
    setStatusMsg("Export HTML généré.");
    clearMessage();
  };

  const addTimelineEvent = (preset?: Partial<TimelineEvent>) => {
    const event: TimelineEvent = {
      id: uid("evt"),
      heure: nowHHMM(),
      acteur: preset?.acteur || "client",
      type: preset?.type || "autre",
      systeme: preset?.systeme || "",
      action: preset?.action || "",
      resultat: preset?.resultat || "",
      preuve: preset?.preuve || "",
    };
    setTimeline((prev) => sortByHour([...prev, event]));
  };

  const updateTimelineEvent = (id: string, patch: Partial<TimelineEvent>) => {
    setTimeline((prev) =>
      sortByHour(prev.map((e) => (e.id === id ? { ...e, ...patch } : e)))
    );
  };

  const deleteTimelineEvent = (id: string) => {
    setTimeline((prev) => prev.filter((e) => e.id !== id));
  };

  const duplicateTimelineEvent = (id: string) => {
    const source = timeline.find((e) => e.id === id);
    if (!source) return;
    addTimelineEvent({ ...source, heure: nowHHMM() });
  };

  const addExpertAction = () => {
    const action: ExpertAction = {
      id: uid("act"),
      heure: nowHHMM(),
      objectif: "",
      action: "",
      systeme: "",
      resultat: "",
    };
    setExpertActions((prev) => sortByHour([...prev, action]));
  };

  const updateExpertAction = (id: string, patch: Partial<ExpertAction>) => {
    setExpertActions((prev) =>
      sortByHour(prev.map((a) => (a.id === id ? { ...a, ...patch } : a)))
    );
  };

  const deleteExpertAction = (id: string) => {
    setExpertActions((prev) => prev.filter((a) => a.id !== id));
  };

  if (!sessionUnlocked) {
    return (
      <div style={styles.app}>
        <div style={{ ...styles.shell, maxWidth: 900, paddingTop: 48 }}>
          <div style={styles.card}>
            <h1 style={styles.title}>⚡ Intervention incident / suspicion</h1>
            <p style={{ ...styles.muted, marginTop: 8 }}>
              Gestion multi-dossiers locale. Les contenus des dossiers sont
              chiffrés.
            </p>

            <div style={{ marginTop: 18 }}>
              <Field label="Mot de passe de session">
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  style={styles.input}
                  placeholder="Saisir le mot de passe"
                />
              </Field>
            </div>

            <div style={{ ...styles.row, marginTop: 14 }}>
              <button
                style={{ ...styles.btn, ...styles.btnPrimary }}
                onClick={handleNewMission}
              >
                Nouveau dossier
              </button>
              <button
                style={{ ...styles.btn, ...styles.btnGhost }}
                onClick={() => fileInputRef.current?.click()}
              >
                Importer fichier chiffré
              </button>
              <button
                style={{ ...styles.btn, ...styles.btnDanger }}
                onClick={handleDeleteAllLocal}
              >
                Supprimer tous les dossiers locaux
              </button>
            </div>

            <input
              ref={fileInputRef}
              type="file"
              accept=".json"
              style={{ display: "none" }}
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) handleImportEncryptedFile(f);
                e.currentTarget.value = "";
              }}
            />

            {statusMsg ? (
              <div style={{ marginTop: 14, color: "#93c5fd", fontSize: 14 }}>
                {statusMsg}
              </div>
            ) : null}

            <div style={{ marginTop: 18 }}>
              <h2 style={{ ...styles.h2, marginBottom: 8 }}>
                Dossiers enregistrés
              </h2>
              {dossiers.length === 0 ? (
                <div style={styles.muted}>Aucun dossier local enregistré.</div>
              ) : (
                dossiers.map((d) => (
                  <div key={d.id} style={styles.dossierItem}>
                    <div
                      style={{ ...styles.row, justifyContent: "space-between" }}
                    >
                      <div>
                        <div style={{ fontWeight: 700, fontSize: 16 }}>
                          {d.client}
                        </div>
                        <div style={styles.muted}>
                          {d.dateIntervention || "Date non renseignée"} ·{" "}
                          {d.criticite} · mis à jour le{" "}
                          {new Date(d.updatedAt).toLocaleString("fr-FR")}
                        </div>
                      </div>
                      <div style={styles.row}>
                        <button
                          style={{ ...styles.btn, ...styles.btnSecondary }}
                          onClick={() => handleOpenDossier(d.id)}
                        >
                          Ouvrir
                        </button>
                        <button
                          style={{ ...styles.btn, ...styles.btnDanger }}
                          onClick={() => handleDeleteDossier(d.id)}
                        >
                          Supprimer
                        </button>
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>

            <div
              style={{
                marginTop: 18,
                color: "#94a3b8",
                fontSize: 12,
                lineHeight: 1.5,
              }}
            >
              Le mot de passe sert à ouvrir les dossiers chiffrés. L’index local
              des dossiers reste visible pour permettre la reprise rapide.
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div style={styles.app}>
      <div style={styles.shell}>
        <div style={styles.topbar}>
          <div>
            <h1 style={styles.title}>⚡ Intervention incident / suspicion</h1>
            <div style={styles.muted}>
              {incident.client || "Client non renseigné"} ·{" "}
              {incident.dateIntervention || "—"} · {incident.criticite}
            </div>
          </div>

          <div style={styles.row}>
            <button
              style={{ ...styles.btn, ...styles.btnPrimary }}
              onClick={handleSave}
            >
              💾 Sauvegarder
            </button>
            <button
              style={{ ...styles.btn, ...styles.btnSecondary }}
              onClick={handleExportEncrypted}
            >
              ⬇ Export chiffré
            </button>
            <button
              style={{ ...styles.btn, ...styles.btnGhost }}
              onClick={handleExportHTML}
            >
              📄 Export HTML
            </button>
            <button
              style={{ ...styles.btn, ...styles.btnDanger }}
              onClick={handleLock}
            >
              ← Retour aux dossiers
            </button>
          </div>
        </div>

        {statusMsg ? (
          <div style={{ marginBottom: 12, color: "#93c5fd" }}>{statusMsg}</div>
        ) : null}

        <div style={styles.card}>
          <h2 style={styles.h2}>Fiche d'intervention</h2>

          <div style={styles.grid2}>
            <Field label="Client">
              <input
                style={styles.input}
                value={incident.client}
                onChange={(e) =>
                  setIncident({ ...incident, client: e.target.value })
                }
              />
            </Field>

            <Field label="Contact principal">
              <input
                style={styles.input}
                value={incident.contactPrincipal}
                onChange={(e) =>
                  setIncident({ ...incident, contactPrincipal: e.target.value })
                }
              />
            </Field>

            <Field label="Donneur d’ordre">
              <select
                style={styles.input}
                value={incident.donneurOrdre}
                onChange={(e) =>
                  setIncident({
                    ...incident,
                    donneurOrdre: e.target
                      .value as IncidentInfo["donneurOrdre"],
                    donneurOrdreAutre:
                      e.target.value === "autre"
                        ? incident.donneurOrdreAutre
                        : "",
                  })
                }
              >
                <option value="">Sélectionner...</option>
                {DONNEUR_ORDRE_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </Field>

            <Field label="Mode de détection">
              <select
                style={styles.input}
                value={incident.modeDetection}
                onChange={(e) =>
                  setIncident({
                    ...incident,
                    modeDetection: e.target.value,
                    modeDetectionAutre:
                      e.target.value === "Autre"
                        ? incident.modeDetectionAutre
                        : "",
                  })
                }
              >
                <option value="">Sélectionner...</option>
                {DETECTION_OPTIONS.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </Field>

            <Field label="Type d’incident suspecté">
              <select
                style={styles.input}
                value={incident.typeIncident}
                onChange={(e) =>
                  setIncident({
                    ...incident,
                    typeIncident: e.target.value,
                    typeIncidentAutre:
                      e.target.value === "Autre"
                        ? incident.typeIncidentAutre
                        : "",
                  })
                }
              >
                <option value="">Sélectionner...</option>
                {TYPE_INCIDENT_OPTIONS.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </select>
            </Field>

            <Field label="Date d'intervention">
              <input
                type="date"
                style={styles.input}
                value={incident.dateIntervention}
                onChange={(e) =>
                  setIncident({ ...incident, dateIntervention: e.target.value })
                }
              />
            </Field>

            <Field label="Heure d'arrivée">
              <input
                style={styles.input}
                value={incident.heureArrivee}
                onChange={(e) =>
                  setIncident({ ...incident, heureArrivee: e.target.value })
                }
              />
            </Field>

            <Field label="Criticité initiale">
              <select
                style={styles.input}
                value={incident.criticite}
                onChange={(e) =>
                  setIncident({
                    ...incident,
                    criticite: e.target.value as Criticite,
                  })
                }
              >
                <option value="faible">Faible</option>
                <option value="moyenne">Moyenne</option>
                <option value="elevee">Élevée</option>
                <option value="critique">Critique</option>
              </select>
            </Field>
          </div>

          {incident.donneurOrdre === "autre" && (
            <div style={{ marginTop: 12 }}>
              <Field label="Préciser le donneur d’ordre">
                <input
                  style={styles.input}
                  value={incident.donneurOrdreAutre}
                  onChange={(e) =>
                    setIncident({
                      ...incident,
                      donneurOrdreAutre: e.target.value,
                    })
                  }
                  placeholder="Préciser..."
                />
              </Field>
            </div>
          )}

          {incident.modeDetection === "Autre" && (
            <div style={{ marginTop: 12 }}>
              <Field label="Préciser le mode de détection">
                <input
                  style={styles.input}
                  value={incident.modeDetectionAutre}
                  onChange={(e) =>
                    setIncident({
                      ...incident,
                      modeDetectionAutre: e.target.value,
                    })
                  }
                  placeholder="Préciser..."
                />
              </Field>
            </div>
          )}

          {incident.typeIncident === "Autre" && (
            <div style={{ marginTop: 12 }}>
              <Field label="Préciser le type d’incident">
                <input
                  style={styles.input}
                  value={incident.typeIncidentAutre}
                  onChange={(e) =>
                    setIncident({
                      ...incident,
                      typeIncidentAutre: e.target.value,
                    })
                  }
                  placeholder="Préciser..."
                />
              </Field>
            </div>
          )}

          <div style={{ marginTop: 12 }}>
            <Field label="Symptôme initial">
              <textarea
                style={styles.textarea}
                value={incident.symptomeInitial}
                onChange={(e) =>
                  setIncident({ ...incident, symptomeInitial: e.target.value })
                }
              />
            </Field>
          </div>

          <div style={{ marginTop: 12 }}>
            <Field label="Périmètre présumé">
              <textarea
                style={styles.textarea}
                value={incident.perimetrePresume}
                onChange={(e) =>
                  setIncident({ ...incident, perimetrePresume: e.target.value })
                }
              />
            </Field>
          </div>
        </div>

        <div style={styles.card}>
          <h2 style={styles.h2}>Chronologie</h2>

          <div style={{ ...styles.row, marginBottom: 12 }}>
            <button
              style={{ ...styles.btn, ...styles.btnPrimary }}
              onClick={() => addTimelineEvent()}
            >
              + Ajouter événement
            </button>
            {QUICK_EVENT_PRESETS.map((preset) => (
              <button
                key={preset.label}
                style={styles.smallBtn}
                onClick={() =>
                  addTimelineEvent({
                    type: preset.type,
                    action: preset.action,
                    acteur: preset.acteur || "client",
                  })
                }
              >
                {preset.label}
              </button>
            ))}
          </div>

          {timeline.length === 0 ? (
            <div style={styles.muted}>Aucun événement saisi.</div>
          ) : (
            timeline.map((e) => (
              <div key={e.id} style={styles.eventBox}>
                <div
                  style={{
                    ...styles.row,
                    marginBottom: 8,
                    justifyContent: "space-between",
                  }}
                >
                  <div style={styles.badge}>{EVENT_TYPE_LABELS[e.type]}</div>
                  <div style={styles.row}>
                    <button
                      style={styles.smallBtn}
                      onClick={() => duplicateTimelineEvent(e.id)}
                    >
                      Dupliquer
                    </button>
                    <button
                      style={{ ...styles.smallBtn, background: "#7f1d1d" }}
                      onClick={() => deleteTimelineEvent(e.id)}
                    >
                      Supprimer
                    </button>
                  </div>
                </div>

                <div style={styles.grid2}>
                  <Field label="Heure">
                    <input
                      style={styles.input}
                      value={e.heure}
                      onChange={(ev) =>
                        updateTimelineEvent(e.id, { heure: ev.target.value })
                      }
                    />
                  </Field>
                  <Field label="Acteur">
                    <select
                      style={styles.input}
                      value={e.acteur}
                      onChange={(ev) =>
                        updateTimelineEvent(e.id, {
                          acteur: ev.target.value as Acteur,
                        })
                      }
                    >
                      <option value="client">Client</option>
                      <option value="prestataire">Prestataire</option>
                      <option value="expert">Expert</option>
                    </select>
                  </Field>
                  <Field label="Type">
                    <select
                      style={styles.input}
                      value={e.type}
                      onChange={(ev) =>
                        updateTimelineEvent(e.id, {
                          type: ev.target.value as EventType,
                        })
                      }
                    >
                      {Object.entries(EVENT_TYPE_LABELS).map(([k, v]) => (
                        <option key={k} value={k}>
                          {v}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="Système concerné">
                    <input
                      style={styles.input}
                      value={e.systeme}
                      onChange={(ev) =>
                        updateTimelineEvent(e.id, { systeme: ev.target.value })
                      }
                    />
                  </Field>
                </div>

                <div style={{ marginTop: 10 }}>
                  <Field label="Action">
                    <textarea
                      style={styles.textarea}
                      value={e.action}
                      onChange={(ev) =>
                        updateTimelineEvent(e.id, { action: ev.target.value })
                      }
                    />
                  </Field>
                </div>

                <div style={{ marginTop: 10 }}>
                  <Field label="Résultat / effet">
                    <textarea
                      style={styles.textarea}
                      value={e.resultat}
                      onChange={(ev) =>
                        updateTimelineEvent(e.id, { resultat: ev.target.value })
                      }
                    />
                  </Field>
                </div>

                <div style={{ marginTop: 10 }}>
                  <Field label="Preuve / source">
                    <input
                      style={styles.input}
                      value={e.preuve}
                      onChange={(ev) =>
                        updateTimelineEvent(e.id, { preuve: ev.target.value })
                      }
                      placeholder="Capture, mail, ticket, journal..."
                    />
                  </Field>
                </div>
              </div>
            ))
          )}
        </div>

        <div style={styles.card}>
          <h2 style={styles.h2}>État à l'arrivée</h2>
          <div style={styles.grid2}>
            <Field label="Systèmes touchés">
              <textarea
                style={styles.textarea}
                value={etatInitial.systemesTouches}
                onChange={(e) =>
                  setEtatInitial({
                    ...etatInitial,
                    systemesTouches: e.target.value,
                  })
                }
              />
            </Field>
            <Field label="Comptes suspects">
              <textarea
                style={styles.textarea}
                value={etatInitial.comptesSuspects}
                onChange={(e) =>
                  setEtatInitial({
                    ...etatInitial,
                    comptesSuspects: e.target.value,
                  })
                }
              />
            </Field>
            <Field label="Propagation suspectée">
              <textarea
                style={styles.textarea}
                value={etatInitial.propagationSuspectee}
                onChange={(e) =>
                  setEtatInitial({
                    ...etatInitial,
                    propagationSuspectee: e.target.value,
                  })
                }
              />
            </Field>
            <Field label="Sauvegardes disponibles">
              <textarea
                style={styles.textarea}
                value={etatInitial.sauvegardesDisponibles}
                onChange={(e) =>
                  setEtatInitial({
                    ...etatInitial,
                    sauvegardesDisponibles: e.target.value,
                  })
                }
              />
            </Field>
            <Field label="Logs disponibles">
              <textarea
                style={styles.textarea}
                value={etatInitial.logsDisponibles}
                onChange={(e) =>
                  setEtatInitial({
                    ...etatInitial,
                    logsDisponibles: e.target.value,
                  })
                }
              />
            </Field>
            <Field label="Machines modifiées avant arrivée">
              <textarea
                style={styles.textarea}
                value={etatInitial.machinesModifieesAvantArrivee}
                onChange={(e) =>
                  setEtatInitial({
                    ...etatInitial,
                    machinesModifieesAvantArrivee: e.target.value,
                  })
                }
              />
            </Field>
          </div>

          <div style={{ marginTop: 12 }}>
            <Field label="Risques immédiats">
              <textarea
                style={styles.textarea}
                value={etatInitial.risquesImmediats}
                onChange={(e) =>
                  setEtatInitial({
                    ...etatInitial,
                    risquesImmediats: e.target.value,
                  })
                }
              />
            </Field>
          </div>
        </div>

        <div style={styles.card}>
          <h2 style={styles.h2}>Actions de l'expert</h2>
          <div style={{ marginBottom: 12 }}>
            <button
              style={{ ...styles.btn, ...styles.btnPrimary }}
              onClick={addExpertAction}
            >
              + Ajouter action expert
            </button>
          </div>

          {expertActions.length === 0 ? (
            <div style={styles.muted}>Aucune action expert saisie.</div>
          ) : (
            expertActions.map((a) => (
              <div key={a.id} style={styles.eventBox}>
                <div
                  style={{
                    ...styles.row,
                    marginBottom: 8,
                    justifyContent: "space-between",
                  }}
                >
                  <div style={styles.badge}>Action expert</div>
                  <button
                    style={{ ...styles.smallBtn, background: "#7f1d1d" }}
                    onClick={() => deleteExpertAction(a.id)}
                  >
                    Supprimer
                  </button>
                </div>

                <div style={styles.grid2}>
                  <Field label="Heure">
                    <input
                      style={styles.input}
                      value={a.heure}
                      onChange={(e) =>
                        updateExpertAction(a.id, { heure: e.target.value })
                      }
                    />
                  </Field>
                  <Field label="Système">
                    <input
                      style={styles.input}
                      value={a.systeme}
                      onChange={(e) =>
                        updateExpertAction(a.id, { systeme: e.target.value })
                      }
                    />
                  </Field>
                </div>

                <div style={{ marginTop: 10 }}>
                  <Field label="Objectif">
                    <input
                      style={styles.input}
                      value={a.objectif}
                      onChange={(e) =>
                        updateExpertAction(a.id, { objectif: e.target.value })
                      }
                    />
                  </Field>
                </div>

                <div style={{ marginTop: 10 }}>
                  <Field label="Action">
                    <textarea
                      style={styles.textarea}
                      value={a.action}
                      onChange={(e) =>
                        updateExpertAction(a.id, { action: e.target.value })
                      }
                    />
                  </Field>
                </div>

                <div style={{ marginTop: 10 }}>
                  <Field label="Résultat">
                    <textarea
                      style={styles.textarea}
                      value={a.resultat}
                      onChange={(e) =>
                        updateExpertAction(a.id, { resultat: e.target.value })
                      }
                    />
                  </Field>
                </div>
              </div>
            ))
          )}
        </div>

        <div style={styles.card}>
          <h2 style={styles.h2}>Synthèse rapide</h2>
          <div style={styles.grid2}>
            <Field label="Hypothèse principale">
              <textarea
                style={styles.textarea}
                value={synthese.hypothesePrincipale}
                onChange={(e) =>
                  setSynthese({
                    ...synthese,
                    hypothesePrincipale: e.target.value,
                  })
                }
              />
            </Field>
            <Field label="Périmètre impacté">
              <textarea
                style={styles.textarea}
                value={synthese.perimetreImpacte}
                onChange={(e) =>
                  setSynthese({ ...synthese, perimetreImpacte: e.target.value })
                }
              />
            </Field>
            <Field label="Actions urgentes">
              <textarea
                style={styles.textarea}
                value={synthese.actionsUrgentes}
                onChange={(e) =>
                  setSynthese({ ...synthese, actionsUrgentes: e.target.value })
                }
              />
            </Field>
            <Field label="Recommandations immédiates">
              <textarea
                style={styles.textarea}
                value={synthese.recommandationsImmediates}
                onChange={(e) =>
                  setSynthese({
                    ...synthese,
                    recommandationsImmediates: e.target.value,
                  })
                }
              />
            </Field>
            <Field label="Gravité finale">
              <select
                style={styles.input}
                value={synthese.graviteFinale}
                onChange={(e) =>
                  setSynthese({
                    ...synthese,
                    graviteFinale: e.target.value as Criticite,
                  })
                }
              >
                <option value="faible">Faible</option>
                <option value="moyenne">Moyenne</option>
                <option value="elevee">Élevée</option>
                <option value="critique">Critique</option>
              </select>
            </Field>
          </div>
        </div>
      </div>
    </div>
  );
}
