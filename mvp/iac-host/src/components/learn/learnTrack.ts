export type Track = 'story' | 'direct';

const KEY = 'hactu8-learn-track';

export function savedTrack(): Track | null {
  try {
    const value = window.localStorage.getItem(KEY);
    return value === 'story' || value === 'direct' ? value : null;
  } catch {
    return null;
  }
}

export function saveTrack(track: Track) {
  try { window.localStorage.setItem(KEY, track); } catch { /* private mode: the choice lasts this visit only */ }
}
