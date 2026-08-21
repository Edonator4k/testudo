# SPDX-License-Identifier: Apache-2.0
"""Persistenza — implementazioni degli store definiti in core/.

Il core dichiara i contratti, questo package li implementa su SQLAlchemy.
La separazione non e' cerimoniale: consente di sostituire il motore di
persistenza senza toccare il dominio, ed e' verificata in CI
(tools/import_gate.py vieta l'import di sqlalchemy sotto core/, spi/ e
validators/).

Default SQLite su file, per lo sviluppo e per l'appliance monoutente.
PostgreSQL in produzione: stesso codice, `TESTUDO_DATABASE_URL` diverso.
"""
