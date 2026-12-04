'use client';

import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { DICT, type Dict, type Lang } from './dict';

const KEY = 'qv-lang';

/**
 * Runs in <head> before first paint: picks the language (saved choice, else
 * the browser's), sets lang/dir on <html>, and hides the page for an Arabic
 * visitor until React has rendered the Arabic copy, so English never flashes.
 */
export const LANG_BOOT = `(function(){try{var l=localStorage.getItem('${KEY}');if(!l){var ls=navigator.languages||[navigator.language||''];l=ls.some(function(x){return /^ar/i.test(x)})?'ar':'en'}var h=document.documentElement;h.lang=l;h.dir=l==='ar'?'rtl':'ltr';if(l==='ar'){h.classList.add('lang-pending');setTimeout(function(){h.classList.remove('lang-pending')},1500)}}catch(e){}})();`;

type Ctx = { lang: Lang; t: Dict; setLang: (l: Lang) => void; toggle: () => void };
const LangContext = createContext<Ctx>({ lang: 'en', t: DICT.en, setLang: () => {}, toggle: () => {} });

export function LangProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = useState<Lang>('en');

  useEffect(() => {
    const boot = document.documentElement.lang === 'ar' ? 'ar' : 'en';
    setLangState(boot);
  }, []);

  useEffect(() => {
    const h = document.documentElement;
    h.lang = lang;
    h.dir = DICT[lang].dir;
    // Reveal once the chosen language has rendered.
    requestAnimationFrame(() => h.classList.remove('lang-pending'));
  }, [lang]);

  const setLang = useCallback((l: Lang) => {
    try { localStorage.setItem(KEY, l); } catch { /* private mode */ }
    setLangState(l);
  }, []);
  const toggle = useCallback(() => setLang(lang === 'ar' ? 'en' : 'ar'), [lang, setLang]);

  return <LangContext.Provider value={{ lang, t: DICT[lang], setLang, toggle }}>{children}</LangContext.Provider>;
}

export const useLang = () => useContext(LangContext);
