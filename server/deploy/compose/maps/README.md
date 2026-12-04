Map regions for the server, while you add them: put a `.pmtiles` file here, then

```sh
docker compose exec kinfold kinfold region add home /maps/region.pmtiles --name "Your region"
```

The server copies it into its data volume, so delete it here afterwards. Git ignores everything here but this file.
