# CatchClaw · Examiner un risque lié à l’IA sur son poste

[English](README_EN.md) · [简体中文](README.zh-Hans.md) · [Deutsch](README_DE.md) · [Français](README_FR.md) · [日本語](README_JA.md) · [Русский](README_RU.md)

Une équipe a corrigé les droits d’accès à un service MCP. Dix minutes plus tard, la passerelle appliquait de nouveau l’ancienne règle. Le dossier **support-mcp** permet de comprendre pourquoi la première vérification a réussi et pourquoi le dossier a ensuite été rouvert.

L’interface est disponible en anglais et en chinois simplifié. **Utilisez uniquement des données synthétiques.** L’exercice se déroule sur votre poste sans accès à un environnement client. Il ne modifie aucun déploiement, ne clôture aucun ticket externe et ne démontre pas la couverture d’un système en production.

Le [service d’exécution indépendant](docs/enterprise/runtime-service.md#english) reçoit les événements autorisés, vérifie les actions envisagées et rapproche les appels observés sur plusieurs plateformes. Son guide propose un exercice synthétique local.

[Installation de la suite de sécurité](docs/enterprise/suite-release.md) · [Espace local autorisé](docs/enterprise/field-workspace.md) · [Import OTLP continu](docs/enterprise/runtime-spool.md) · [Critères d'acceptation](docs/enterprise/production-readiness.md)

L’espace de [travail d’exécution](docs/enterprise/runtime-workbench.md) permet d’inventorier les actifs IA autorisés, d’examiner les éléments de preuve et de suivre les activités entre plateformes. Il accepte des exports approuvés d’[infrastructure](docs/enterprise/local-asset-catalogs.md), de [modèles](docs/enterprise/local-model-catalog.md) et de [configurations MCP](docs/enterprise/local-mcp-catalog.md). La [revue locale des correctifs](docs/enterprise/supply-patch-review.md) rapproche les versions observées indépendamment et les avis des fournisseurs. Le [rapport de validation](docs/enterprise/ai-security-platform-iteration-acceptance.md) précise le périmètre vérifié.

La [revue des points d’entrée IA](docs/enterprise/perimeter-posture-review.md) compare les inventaires et passerelles approuvés avec des observations externes indépendantes déjà disponibles, afin de vérifier l’exposition, l’authentification et la restauration observée.

## Ouvrir l’espace de travail

Le nom du ZIP commence par `catchclaw-workbench-`, suivi de `windows`, `darwin` (macOS) ou `linux`. Choisissez `amd64` pour un processeur Intel ou AMD 64 bits et `arm64` pour un appareil ARM64, notamment un Mac avec puce Apple.

1. Dans [Workbench packages](https://github.com/Coff0xc/catchclaw/actions/workflows/workbench-packages.yml), sélectionnez une exécution réussie pour une révision de confiance. Téléchargez le ZIP adapté à votre système et à votre processeur ainsi que le fichier `SHA256SUMS` de la même exécution. Ces fichiers non signés restent disponibles sept jours. L’outil en ligne de commande complet est distribué séparément.
2. [Vérifiez la somme de contrôle](docs/enterprise/workbench-packages.md), puis extrayez tout le contenu du ZIP. Vérifiez aussi la provenance des fichiers et respectez les règles d’approbation de votre organisation.
3. Sous Windows, ouvrez `Start-CatchClaw.cmd`. Sous macOS, ouvrez `Start-CatchClaw.command`. Sous Linux, exécutez `./Start-CatchClaw.sh` dans le dossier extrait. Gardez le terminal ouvert. Si le navigateur ne démarre pas, copiez l’adresse locale affichée avec `127.0.0.1` et le numéro de port.

Si le téléchargement a expiré, placez-vous à la racine du dépôt. Avec Go 1.26 ou une version ultérieure et les dépendances du projet, lancez les commandes suivantes.

```sh
cd go
go run ./cmd/catchclaw-workbench --open
```

## Suivre une intervention dès le premier contrôle

Dans une session vide, cliquez sur **Guided shift → Start exercise → Run check**. Ouvrez `support-mcp`, puis revenez à l’exercice pour lancer **Verify repair** et **Run follow-up**. Examinez ensuite le point d’accès à identifier et les trois déploiements concernés par `DEMO-MCP-01`. Les [sept étapes](docs/enterprise/guided-shift.md#en) utilisent des données synthétiques locales.

## Examiner l’exemple complet dans une autre session

1. Dans **Overview**, faites défiler la page jusqu’en dessous des exercices guidés. Cliquez sur **Load sample**, puis sur **Open support-mcp**.
2. Cliquez sur **Verify the repair**. À 12 h 21 UTC, les éléments disponibles justifiaient la clôture. L’en-tête affiche toujours l’état le plus récent du dossier.
3. Cliquez sur **Verify with follow-up**. À 12 h 31 UTC, l’ancienne règle était de nouveau en vigueur. Comparez les résultats dans **Verification runs**.
4. Dans **Advisories**, recherchez **DEMO-MCP-01**. Le problème est réapparu sur un déploiement. Vérifiez si le deuxième utilise encore la version concernée avant de le mettre à jour. La version du troisième n’a jamais été confirmée.

Par défaut, la session reste en mémoire. La [chronologie de T-17](docs/enterprise/refund-timeline.md#en) crée à la demande deux bases temporaires d’événements synthétiques et les supprime à la fin du calcul. Appuyez sur `Ctrl+C` dans le terminal pour arrêter le programme et effacer la session. Fermer l’onglet laisse le programme actif. Ouvrez une session vide pour chaque [exercice guidé](docs/enterprise/guided-exercise.md), y compris **MCP cases** et **Shared service**. Consultez les guides pour [importer des rapports Go synthétiques](examples/enterprise/workbench/README.md) ou [conserver le travail en local](docs/enterprise/local-workspace.md).

[Présentation du produit](README.md) · [Limites des vérifications](docs/enterprise/README.en.md) · [Sécurité](SECURITY.md) · [Licence](LICENSE)

Les versions précédentes de ce guide restent accessibles dans l’historique du fichier.
