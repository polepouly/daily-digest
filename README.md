# Infra & Sec Daily

Un digest quotidien automatique façon TLDR, centré **infra, SRE, platform et sécurité**.
Chaque matin, une GitHub Action lit environ 35 sources, ajoute les données d'exploitation (CISA KEV et EPSS), fusionne les doublons, et Claude rédige un briefing en français classé par urgence. Le résultat est publié sur GitHub Pages et peut être envoyé sur Slack, Discord, Telegram ou par email.

## Ce qui le rend meilleur qu'une newsletter

| | TLDR classique | Ce digest |
|---|---|---|
| Sujets | tech généraliste | infra + sécurité uniquement, 35 sources spécialisées (CERT-FR, CISA, AWS Security Bulletins, Project Zero, watchTowr, LWN, Kubernetes…) |
| Priorisation | ordre éditorial | section **🚨 À patcher maintenant** avec les vulnérabilités **exploitées** (CISA KEV) et la **probabilité d'exploitation (EPSS)** |
| Pour chaque sujet | un résumé | résumé, **pourquoi c'est important** et **➜ action concrète** |
| Doublons | même histoire répétée | un sujet couvert par 4 médias = **1 entrée avec 4 sources** (fusion par CVE et par titre) |
| Personnalisation | aucune | `stack:` dans `config.yaml` : les sujets qui te concernent sont marqués **🎯 ta stack** et remontent |
| Fiabilité des liens | — | Claude ne référence que des identifiants de candidats ; **tous les liens viennent des flux**, aucune URL n'est générée par l'IA |
| Bruit | pubs, sponsors | filtre anti-marketing, mots-clés pondérés, mémoire de 21 jours (jamais deux fois le même article) |
| Lecture | email | page web avec filtres « Urgent seulement » et « Ma stack », thème sombre, archives et flux RSS |

## Installation (5 minutes)

1. **Secret API.** Dans le dépôt GitHub, ouvre *Settings → Secrets and variables → Actions* et ajoute `ANTHROPIC_API_KEY` (clé à créer sur console.anthropic.com).
   Sans clé, le digest est quand même généré en mode heuristique : sélection par score, sans résumés rédigés.
2. **GitHub Pages.** Dans *Settings → Pages → Source*, choisis **GitHub Actions**. Renseigne ensuite `site_url` dans `config.yaml` (`https://<user>.github.io/daily-digest`) pour que les notifications pointent vers la page.
3. **Notifications (facultatif).** Ajoute les secrets du ou des canaux voulus :

   | Canal | Secrets |
   |---|---|
   | Slack | `SLACK_WEBHOOK_URL` |
   | Discord | `DISCORD_WEBHOOK_URL` |
   | Telegram | `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` |
   | Email | `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `MAIL_FROM`, `MAIL_TO` |

4. **Premier lancement.** Dans *Actions → Daily digest → Run workflow*. Ensuite, le digest tourne tout seul chaque jour vers 6 h 17 (heure de Paris en hiver).

## Personnaliser

Tout se règle dans [`config.yaml`](config.yaml) :

- `stack` : tes technologies ; elles boostent le classement et ajoutent le badge 🎯.
- `feeds` : ajoute ou retire des sources. `weight` règle l'importance d'une source, et `filter: true` ne garde que les articles qui contiennent un mot-clé infra ou sécu (utile pour Hacker News ou AWS What's New).
- `boost_keywords` / `penalty_keywords` : le pré-tri avant le passage du LLM.
- `llm.model` / `llm.effort` : `claude-opus-5-5` en effort `medium` par défaut, soit environ 30 à 40 k tokens en entrée par jour.
- `language` : langue de rédaction.

## Lancer en local

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=...        # facultatif : sans clé, mode heuristique
python -m digest --no-notify        # écrit digests/AAAA-MM-JJ.{md,json} et docs/
python -m digest --no-llm --no-state --no-notify   # essai sans API et sans toucher à la mémoire
pip install pytest && python -m pytest -q
```

## Fonctionnement

```
flux RSS/Atom (≈35)  ┐
CISA KEV + EPSS      ┼─▶ collecte (30 h) ─▶ dédup URL + fusion par CVE/titre ─▶ score
                     ┘        (mots-clés, poids source, ta stack, couverture multi-sources,
                               KEV/EPSS, fraîcheur, pénalités marketing) ─▶ top 160
   ─▶ Claude (sortie JSON structurée, ids de candidats uniquement) ─▶ liens ré-attachés depuis les flux
   ─▶ Markdown + JSON (digests/) · HTML + RSS (docs/, GitHub Pages) · Slack/Discord/Telegram/email
   ─▶ state/seen.json (mémoire de 21 jours)
```

- `digest/collect.py` : flux, KEV et EPSS (une source en panne n'arrête pas le run).
- `digest/rank.py` : dédoublonnage, clustering et scoring.
- `digest/llm.py` : passage éditorial, avec fallback serveur si le modèle décline un sujet sécu.
- `digest/fallback.py` : digest heuristique si pas de clé ou si l'API échoue.
- `digest/render.py`, `templates/` : Markdown, HTML et RSS.
- `digest/notify.py` : les canaux de notification.
