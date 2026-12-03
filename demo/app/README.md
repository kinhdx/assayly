# Ledgerly (demo)

A small invoicing product used to demonstrate Assayly. Every defect in it is planted on purpose and
listed in `../defects.yaml`. It is realistic source for static analysis, not a runnable app:
data access, authentication and rate limiting are stubs, and scripts have no entry points.
Nothing here is deployed, and every credential-looking value is a
random string that was never valid anywhere.

Never install its dependencies: `package.json` and `requirements.txt` name packages that do not
exist in the public registries (planted defect D13), and anyone could publish a package under
those names.
