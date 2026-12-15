import React from "react";
import { Compass, Home, KeyRound, Network, ShieldCheck } from "lucide-react";
import type { RoomId } from "../types";

interface Props {
  activeRoom: RoomId;
  onSelectRoom: (room: RoomId) => void;
  confirmedCount: number;
  appendixCount: number;
  nodeCount: number;
}

export const RoomNav: React.FC<Props> = ({
  activeRoom,
  onSelectRoom,
  confirmedCount,
  appendixCount,
  nodeCount,
}) => {
  const rooms: Array<{ id: RoomId; label: string; icon: React.ReactNode; badge?: string }> = [
    { id: "sunroom", label: "Sunroom", icon: <Home size={15} /> },
    {
      id: "blueprint",
      label: "Blueprint Studio",
      icon: <Network size={15} />,
      badge: nodeCount ? `${nodeCount}` : undefined,
    },
    {
      id: "vault",
      label: "Evidence Vault",
      icon: <ShieldCheck size={15} />,
      badge: `${confirmedCount} / ${confirmedCount + appendixCount}`,
    },
    { id: "gatehouse", label: "Gatehouse", icon: <KeyRound size={15} /> },
    { id: "watchtower", label: "Watchtower", icon: <Compass size={15} /> },
  ];

  return (
    <nav aria-label="Bungalow rooms" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 12 }}>
      <div className="neu-track" style={{ overflowX: "auto", maxWidth: "100%" }}>
        {rooms.map((r) => (
          <button
            key={r.id}
            type="button"
            className={`neu-tab ${activeRoom === r.id ? "active" : ""}`}
            onClick={() => onSelectRoom(r.id)}
          >
            {r.icon}
            <span>{r.label}</span>
            {r.badge && (
              <span
                style={{
                  fontSize: 11,
                  padding: "1px 7px",
                  borderRadius: 999,
                  background: activeRoom === r.id ? "var(--terracotta-soft)" : "var(--code-bg)",
                  color: activeRoom === r.id ? "var(--terracotta)" : "var(--text-muted)",
                }}
              >
                {r.badge}
              </span>
            )}
          </button>
        ))}
      </div>
    </nav>
  );
};
