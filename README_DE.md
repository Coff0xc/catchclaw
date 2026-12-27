# CatchClaw · KI-Risiken lokal prüfen

[English](README_EN.md) · [简体中文](README.zh-Hans.md) · [Deutsch](README_DE.md) · [Français](README_FR.md) · [日本語](README_JA.md) · [Русский](README_RU.md)

Ein Team hat den Zugriff auf einen MCP-Dienst korrigiert. Zehn Minuten später galt am Gateway wieder die alte Regel. Am Fall **support-mcp** lässt sich nachvollziehen, warum die erste Prüfung erfolgreich war und der Fall trotzdem wieder offen ist.

Die Oberfläche ist auf Englisch und vereinfachtem Chinesisch verfügbar. **Verwenden Sie ausschließlich synthetische Daten.** Die Übung läuft lokal und benötigt keinen Kundenzugang. Sie ändert keine produktiven Systeme, schließt keine externen Tickets und belegt keine Abdeckung im produktiven Betrieb.

Der separate [Laufzeitdienst](docs/enterprise/runtime-service.md#english) empfängt autorisierte Ereignisse, prüft geplante Aktionen und ordnet belegte Aufrufe plattformübergreifend zu. Die Anleitung enthält eine lokale synthetische Übung.

[Installation der Sicherheits-Suite](docs/enterprise/suite-release.md) · [Autorisierter lokaler Arbeitsbereich](docs/enterprise/field-workspace.md) · [Kontinuierlicher OTLP-Import](docs/enterprise/runtime-spool.md) · [Produktabnahme](docs/enterprise/production-readiness.md)

Im [Laufzeit-Arbeitsbereich](docs/enterprise/runtime-workbench.md) lassen sich autorisierte KI-Ressourcen erfassen, zugehörige Nachweise prüfen und plattformübergreifende Aktivitäten untersuchen. Genehmigte [Infrastruktur-](docs/enterprise/local-asset-catalogs.md), [Modell-](docs/enterprise/local-model-catalog.md) und [MCP-Konfigurationsexporte](docs/enterprise/local-mcp-catalog.md) können eingelesen werden. Die [lokale Patch-Prüfung](docs/enterprise/supply-patch-review.md) gleicht unabhängig erfasste Versionen mit Herstellerangaben ab. Der [Abnahmebericht](docs/enterprise/ai-security-platform-iteration-acceptance.md) dokumentiert den geprüften Umfang.

Die [Prüfung externer KI-Zugänge](docs/enterprise/perimeter-posture-review.md) gleicht genehmigte Bestands- und Gateway-Daten mit vorhandenen unabhängigen Beobachtungen ab, um Exposition, Authentifizierung und beobachtete Wiederherstellung zu beurteilen.

## Arbeitsbereich starten

Die ZIP-Dateien beginnen mit `catchclaw-workbench-`. Darauf folgen `windows`, `darwin` (macOS) oder `linux` und die Prozessorarchitektur. Wählen Sie `amd64` für 64-Bit-Prozessoren von Intel oder AMD und `arm64` für ARM64-Geräte, etwa Macs mit Apple-Chip.

1. Wählen Sie unter [Workbench packages](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml) einen erfolgreichen Lauf für einen vertrauenswürdigen Commit. Laden Sie die ZIP-Datei für Ihr Betriebssystem und Ihren Prozessor sowie `SHA256SUMS` aus demselben Lauf herunter. Die unsignierten Pakete stehen sieben Tage lang bereit. Das vollständige Kommandozeilenprogramm ist separat erhältlich.
2. [Vergleichen Sie die Prüfsumme](docs/enterprise/workbench-packages.md) und entpacken Sie das gesamte Archiv. Prüfen Sie die Herkunft der Dateien gesondert und beachten Sie die Freigabevorgaben Ihrer Organisation.
3. Öffnen Sie unter Windows `Start-CatchClaw.cmd`, unter macOS `Start-CatchClaw.command`. Unter Linux führen Sie im entpackten Verzeichnis `./Start-CatchClaw.sh` aus. Lassen Sie das Terminal geöffnet. Falls sich der Browser nicht öffnet, kopieren Sie die angezeigte Adresse mit `127.0.0.1` und Port in die Adresszeile.

Wenn das Paket nicht mehr verfügbar ist, können Sie die Anwendung aus dem Stammverzeichnis des Repositorys starten. Sie benötigen Go ab Version 1.26 und die Projektabhängigkeiten.

```sh
cd go
go run ./cmd/catchclaw-workbench --open
```

## Einen Dienst von Anfang an durchspielen

Wählen Sie in einer leeren Sitzung **Guided shift → Start exercise → Run check**. Öffnen Sie `support-mcp` und kehren Sie zur Übung zurück. Wählen Sie **Verify repair** und **Run follow-up**. Prüfen Sie danach den neuen Zugang und die drei Bereitstellungen aus `DEMO-MCP-01`. Die [sieben Schritte](docs/enterprise/guided-shift.md#en) verwenden lokale, synthetische Daten.

## Das vollständige Beispiel in einer eigenen Sitzung prüfen

1. Scrollen Sie unter **Overview** bis unter die geführten Übungen. Wählen Sie **Load sample** und anschließend **Open support-mcp**.
2. Mit **Verify the repair** prüfen Sie den Stand von 12:21 Uhr UTC. Die Belege sprechen zu diesem Zeitpunkt für den Abschluss. Oben bleibt der aktuelle Fallstatus sichtbar.
3. Wählen Sie **Verify with follow-up**. Um 12:31 Uhr UTC war wieder die alte Regel aktiv. Vergleichen Sie beide Ergebnisse unter **Verification runs**.
4. Suchen Sie unter **Advisories** nach **DEMO-MCP-01**. Bei einer Installation ist das Problem erneut aufgetreten. Prüfen Sie vor dem Update, ob auf der zweiten noch die betroffene Version läuft. Bei der dritten ist die Version unbekannt.

Die Standardsitzung liegt im Arbeitsspeicher. Für die optionale [Zeitleiste von T-17](docs/enterprise/refund-timeline.md#en) werden zwei temporäre Datenbanken mit synthetischen Ereignissen angelegt und nach dem Abruf gelöscht. Mit `Strg+C` im Terminal beenden Sie den Prozess und verwerfen die Sitzung. Wenn Sie nur den Tab schließen, läuft der Prozess weiter. Starten Sie für jede [geführte Übung](docs/enterprise/guided-exercise.md) eine leere Sitzung, auch für **MCP cases** und **Shared service**. Weitere Anleitungen behandeln den [Import synthetischer Go-Berichte](examples/enterprise/workbench/README.md) und die [lokale Speicherung](docs/enterprise/local-workspace.md).

[Produktübersicht](README.md) · [Umfang der Prüfungen](docs/enterprise/README.en.md) · [Sicherheit](SECURITY.md) · [Lizenz](LICENSE)

Frühere Fassungen finden Sie im Versionsverlauf dieser Datei.
