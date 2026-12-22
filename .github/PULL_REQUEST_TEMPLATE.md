## Что изменено

<!-- Коротко опиши суть изменений и какую проблему они решают -->

## Связанный Issue

<!-- Например: Closes #12 -->

## Чеклист проверки

- [ ] Сборка `cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release && cmake --build build` проходит без ошибок
- [ ] Все тесты `ctest --test-dir build --output-on-failure` проходят на 100%
- [ ] Соблюдено разделение слоёв (`core/` — строго чистый C11 без C++/STL; `ui_web/` — без `<windivert.h>`)
- [ ] Если добавлен новый параметр/стратегия — обновлены `core/`, `ui_web/cmdline_parser.cpp`, `ui_web/app_backend.cpp` и локализация `I18N` (RU/EN) в `ui_web/web/index.html`
