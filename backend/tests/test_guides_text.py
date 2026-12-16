"""guides.text режет «как исправить» до первого ": " у правил с WHY: обрезка не должна ломать текст."""

from app import guides


def test_cut_fix_text_is_whole():
    # регрессия: «Включите TLS 1.3 (nginx.» и «Уберите privileged.» - обрыв внутри скобок и на имени поля
    for key in guides.RULES:
        if key not in guides.WHY:
            continue
        for lang in ("ru", "en"):
            _title, fix = guides.text(key, lang)
            assert fix.count("(") == fix.count(")"), (key, lang, fix)
            assert len(fix) >= 15, (key, lang, fix)
