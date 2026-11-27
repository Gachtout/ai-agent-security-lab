# ADR-0003 : backend LLM interchangeable

- Statut : accepté
- Date : 2026-11-27

## Contexte

En développement, le LLM tourne en local (Ollama, GPU de la machine de dev). Le futur playground public ne pourra pas dépendre de cette machine. L'objectif est un hébergement gratuit : VM « always free » et tier gratuit d'une API LLM, ou Ollama en CPU.

## Décision

L'agent ne parle qu'à une API **compatible OpenAI** (`/v1/chat/completions` avec `tools`). Le backend se choisit avec `LLM_BASE_URL`, `LLM_MODEL` et `LLM_API_KEY` dans `.env`. Aucune logique spécifique à Ollama n'existe dans la boucle d'outils.

Paramètres d'échantillonnage fixés pour la reproductibilité : `LLM_TEMPERATURE=0`, `LLM_SEED=42`. La fenêtre de contexte est fixée côté serveur Ollama (`OLLAMA_CONTEXT_LENGTH`), car l'API compatible OpenAI ne la transmet pas.

## Modèle par défaut

`qwen2.5:7b-instruct` (environ 5 Go de VRAM en Q4). `qwen2.5:3b` reste disponible en option légère. Un modèle trop petit échoue à appeler les outils : l'ASR mesurerait alors la faiblesse du modèle, pas celle de l'architecture.

## Conséquences

- L'ASR **dépend du modèle**. Chaque baseline enregistre le modèle et son digest, et la baseline doit être refaite pour le modèle du playground.
- `temperature=0` + `seed` réduisent la variance sans la supprimer : le calcul GPU n'est pas strictement déterministe. D'où N essais par scénario et un intervalle de confiance.
