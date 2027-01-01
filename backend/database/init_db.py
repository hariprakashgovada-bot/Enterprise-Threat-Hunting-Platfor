
from backend.database.database import engine, Base
from backend.database.models import (
    SecurityEventDB,
    SecurityAlertDB,
    AttackCorrelationDB,
    MitreMappingDB,
    ThreatHuntingFindingDB,
)


def initialize_database():
    Base.metadata.create_all(bind=engine)
    print("[SUCCESS] PostgreSQL tables created successfully.")

    for table in Base.metadata.sorted_tables:
        print(f"[TABLE] {table.name}")


if __name__ == "__main__":
    initialize_database()
