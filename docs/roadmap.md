# Roadmap

Ideas for after the hackathon. None of this is built. The detectors already take plain rows rather than reading git, which is what makes these possible.

1. **A gate before object storage.** The same engine as a CLI or library, run on each data batch before it's uploaded to S3 or similar, through a "files" adapter.
2. **Base profiles at scale.** Compare new rows with a small precomputed profile (n-gram index, MinHash signatures, response and label distributions) instead of the whole dataset, so it works when data outgrows git.
3. **Hugging Face and similar platforms.** Run the engine on dataset-repo pull requests through platform webhooks. Chainguard Checks is GitHub-only today, so this would be a separate integration.
4. **Smarter detectors.** Optional embedding-based detection of semantic triggers, and per-contributor history.
