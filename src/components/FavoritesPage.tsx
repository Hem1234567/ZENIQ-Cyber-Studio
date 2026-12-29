import React from 'react';
import { Star } from 'lucide-react';
import { useApp } from '../stores/app';
import { getTool, CATEGORY_BY_ID } from '../registry';

export default function FavoritesPage() {
  const favorites = useApp((s) => s.favorites);
  const openTool = useApp((s) => s.openTool);
  const toggleFavorite = useApp((s) => s.toggleFavorite);

  return (
    <div className="p-4 max-w-4xl mx-auto">
      <h1 className="text-xl font-semibold mb-1 flex items-center gap-2"><Star size={20} className="z-accent" /> Favorites</h1>
      <p className="z-muted mb-3">Tools you marked with the Favorite button ({favorites.length}).</p>
      {favorites.length === 0 && <div className="z-card p-4 z-muted text-sm">No favorites yet. Open a tool and press Favorite to pin it here and in the sidebar.</div>}
      <div className="grid sm:grid-cols-2 gap-2">
        {favorites.map((id) => {
          const t = getTool(id);
          if (!t) return null;
          return (
            <div key={id} className="z-card p-3 flex items-start gap-2">
              <div className="flex-1 min-w-0">
                <button className="font-medium hover:underline text-left" onClick={() => openTool(id, { title: t.name })}>{t.name}</button>
                <div className="z-muted text-xs">{CATEGORY_BY_ID[t.category].module} · {CATEGORY_BY_ID[t.category].name}</div>
                <div className="z-muted text-xs mt-1">{t.description}</div>
              </div>
              <button className="z-btn" style={{ padding: 4 }} title="Remove from favorites" onClick={() => toggleFavorite(id)}><Star size={13} style={{ fill: 'var(--z-accent)', color: 'var(--z-accent)' }} /></button>
            </div>
          );
        })}
      </div>
    </div>
  );
}
