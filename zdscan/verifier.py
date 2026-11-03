"""Dogrulayici (Kisi 3) - STUB. Su an bulguyu degistirmeden dondurur (verified=None).

Fikirler (internetsiz, yerel):
  1. Python: LLM'den PoC girdisi uretip fonksiyonu subprocess icinde (timeout + kaynak siniri) calistir;
     beklenen istisna/cikti olusursa verified=True.
  2. C: gcc -fsanitize=address,undefined ile kucuk bir harness derle, PoC girdisiyle calistir;
     sanitizer raporu -> verified=True.
  3. PoC uretilemezse verified=None birak (False yapma): bu 'dogrulanamadi' demektir.
"""


def verify(finding, cand):
    return finding
