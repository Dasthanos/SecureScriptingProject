# RAG entegrasyonu (zdscan'a 3 adimda)

1. Dosyalari kopyala:  zdscan/rag.py -> senin zdscan/ klasorune
                       tools/, rag/, tests/, bench/ -> proje kokune
2. python tools/seed_kb.py                      # internetsiz baslangic KB (31 kayit)
   python tools/build_kb.py cwec_latest.xml.zip --out rag/kb.jsonl   # tam KB (bir kez indir)
3. pipeline.py icinde:

    from .rag import load_default, context_for
    store = None if args.no_rag else load_default("rag")      # scan basinda 1 kez
    ...
    # her aday icin, auditor prompt'u kurulmadan once:
    ref = context_for(store, cand.code, lang=cand.lang, tags=cand.tags)
    prompt = auditor_prompt(cand) + ("\n\n" + ref if ref else "")

   __main__.py'ye:  scan_parser.add_argument("--no-rag", action="store_true")

Alan adlari (cand.code / lang / tags) sende farkliysa sadece o uc isim degisir.
Test:  python tests/test_rag.py
Demo:  python zdscan/rag.py --stats
       python zdscan/rag.py --file tests/samples/xxx.c
