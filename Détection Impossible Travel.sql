/* =====================================================
    DETECTION IMPOSSIBLE TRAVEL
   Détection déplacement impossible entre pays
===================================================== */

-------------------------------------------------------
-- 1 Table historique des connexions
-------------------------------------------------------

CREATE TABLE IF NOT EXISTS user_login_history (
    id SERIAL PRIMARY KEY,
    username TEXT,
    ip_address TEXT,
    country TEXT,
    latitude FLOAT,
    longitude FLOAT,
    login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-------------------------------------------------------
-- 2 Fonction récupérer géolocalisation IP
-------------------------------------------------------

CREATE OR REPLACE FUNCTION get_geo_from_ip(ip TEXT)
RETURNS TABLE(country TEXT, lat FLOAT, lon FLOAT) AS $$
DECLARE
    result JSON;
BEGIN

    IF ip IS NULL THEN
        RETURN QUERY SELECT 'UNKNOWN', 0, 0;
    END IF;

    result := maxmind_lookup(
        '/usr/share/GeoIP/GeoLite2-City.mmdb',
        ip
    );

    RETURN QUERY
    SELECT
        result->'country'->>'iso_code',
        (result->'location'->>'latitude')::FLOAT,
        (result->'location'->>'longitude')::FLOAT;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 3 Fonction calcul distance (Haversine)
-------------------------------------------------------

CREATE OR REPLACE FUNCTION calc_distance_km(
    lat1 FLOAT, lon1 FLOAT,
    lat2 FLOAT, lon2 FLOAT
)
RETURNS FLOAT AS $$
DECLARE
    R FLOAT := 6371; -- rayon Terre km
    dlat FLOAT;
    dlon FLOAT;
    a FLOAT;
    c FLOAT;
BEGIN

    dlat := radians(lat2 - lat1);
    dlon := radians(lon2 - lon1);

    a := sin(dlat/2)^2 +
         cos(radians(lat1)) * cos(radians(lat2)) *
         sin(dlon/2)^2;

    c := 2 * atan2(sqrt(a), sqrt(1-a));

    RETURN R * c;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 4 Fonction détection Impossible Travel
-------------------------------------------------------

CREATE OR REPLACE FUNCTION detect_impossible_travel()
RETURNS TRIGGER AS $$
DECLARE
    prev RECORD;
    current_country TEXT;
    current_lat FLOAT;
    current_lon FLOAT;
    distance FLOAT;
    time_diff FLOAT;
    speed FLOAT;
    max_speed FLOAT := 900; -- km/h avion
BEGIN

    -- Récupérer géolocalisation actuelle
    SELECT country, lat, lon
    INTO current_country, current_lat, current_lon
    FROM get_geo_from_ip(NEW.client_addr);

    -- Dernière connexion de l’utilisateur
    SELECT *
    INTO prev
    FROM user_login_history
    WHERE username = NEW.username
    ORDER BY login_time DESC
    LIMIT 1;

    IF prev.id IS NOT NULL THEN

        distance := calc_distance_km(
            prev.latitude, prev.longitude,
            current_lat, current_lon
        );

        time_diff := EXTRACT(EPOCH FROM (NOW() - prev.login_time)) / 3600;

        IF time_diff > 0 THEN
            speed := distance / time_diff;

            --  Détection anomalie
            IF speed > max_speed THEN

                -- journaliser
                INSERT INTO audit_log(username, action, table_name, query, client_addr)
                VALUES (
                    NEW.username,
                    'IMPOSSIBLE_TRAVEL',
                    'SECURITY',
                    'Distance=' || distance || 'km Vitesse=' || speed || 'km/h',
                    NEW.client_addr
                );

                -- blocage firewall global
                PERFORM block_ip_everywhere(
                    NEW.client_addr,
                    'Impossible travel detecte (' || speed || ' km/h)'
                );

                -- désactiver compte
                EXECUTE format('ALTER ROLE %I NOLOGIN;', NEW.username);

            END IF;

        END IF;
    END IF;

    -- Enregistrer connexion actuelle
    INSERT INTO user_login_history(
        username, ip_address, country, latitude, longitude
    )
    VALUES (
        NEW.username,
        NEW.client_addr,
        current_country,
        current_lat,
        current_lon
    );

    RETURN NEW;

END;
$$ LANGUAGE plpgsql;

-------------------------------------------------------
-- 5 Trigger surveillance
-------------------------------------------------------

DROP TRIGGER IF EXISTS impossible_travel_monitor ON audit_log;

CREATE TRIGGER impossible_travel_monitor
AFTER INSERT ON audit_log
FOR EACH ROW
EXECUTE FUNCTION detect_impossible_travel();

-------------------------------------------------------
-- 6 Vue monitoring
-------------------------------------------------------

CREATE OR REPLACE VIEW impossible_travel_alerts AS
SELECT
    username,
    client_addr,
    query,
    date_action
FROM audit_log
WHERE action = 'IMPOSSIBLE_TRAVEL'
ORDER BY date_action DESC;

-------------------------------------------------------
-- 7 Vérification
-------------------------------------------------------

-- Voir alertes
-- SELECT * FROM impossible_travel_alerts;
