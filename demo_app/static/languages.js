(() => {
    const rows = [
        ['Ready to get in?', 'साइन इन करें', '¿Listo para entrar?', 'Prêt à vous connecter ?', 'Bereit zur Anmeldung?'],
        ['Pick how you’d like to sign in.', 'साइन इन करने का तरीका चुनें।', 'Elige cómo iniciar sesión.', 'Choisissez votre méthode de connexion.', 'Wählen Sie Ihre Anmeldemethode.'],
        ['Sign-in method', 'साइन इन का तरीका', 'Método de acceso', 'Méthode de connexion', 'Anmeldemethode'],
        ['Password', 'पासवर्ड', 'Contraseña', 'Mot de passe', 'Passwort'],
        ['+ code', '+ कोड', '+ código', '+ code', '+ Code'],
        ['Passkey', 'पासकी', 'Clave de acceso', 'Clé d’accès', 'Passkey'],
        ['Work email', 'कार्य ईमेल', 'Correo de trabajo', 'E-mail professionnel', 'Geschäftliche E-Mail'],
        ['Authenticator code', 'प्रमाणक कोड', 'Código del autenticador', 'Code d’authentification', 'Authentifizierungscode'],
        ['Sign in', 'साइन इन', 'Iniciar sesión', 'Se connecter', 'Anmelden'],
        ['Sign in →', 'साइन इन →', 'Iniciar sesión →', 'Se connecter →', 'Anmelden →'],
        ['Continue', 'जारी रखें', 'Continuar', 'Continuer', 'Weiter'],
        ['Create a workspace', 'वर्कस्पेस बनाएँ', 'Crear un espacio', 'Créer un espace', 'Arbeitsbereich erstellen'],
        ['Workspace', 'वर्कस्पेस', 'Espacio de trabajo', 'Espace de travail', 'Arbeitsbereich'],
        ['WORKSPACE', 'वर्कस्पेस', 'ESPACIO DE TRABAJO', 'ESPACE DE TRAVAIL', 'ARBEITSBEREICH'],
        ['Overview', 'अवलोकन', 'Resumen', 'Vue d’ensemble', 'Übersicht'],
        ['Passkeys', 'पासकी', 'Claves de acceso', 'Clés d’accès', 'Passkeys'],
        ['Protected transfers', 'सुरक्षित हस्तांतरण', 'Transferencias protegidas', 'Transferts protégés', 'Geschützte Überweisungen'],
        ['Connected websites', 'जुड़ी वेबसाइटें', 'Sitios conectados', 'Sites connectés', 'Verbundene Websites'],
        ['Session inspection', 'सत्र निरीक्षण', 'Inspección de sesión', 'Inspection de session', 'Sitzungsprüfung'],
        ['Policy studio', 'नीति प्रबंधन', 'Estudio de políticas', 'Gestion des politiques', 'Richtlinienverwaltung'],
        ['Risk intelligence', 'जोखिम विश्लेषण', 'Análisis de riesgos', 'Analyse des risques', 'Risikoanalyse'],
        ['Response center', 'प्रतिक्रिया केंद्र', 'Centro de respuesta', 'Centre de réponse', 'Reaktionszentrum'],
        ['Audit trail', 'ऑडिट रिकॉर्ड', 'Registro de auditoría', 'Journal d’audit', 'Prüfprotokoll'],
        ['Identity & access', 'पहचान और पहुँच', 'Identidad y acceso', 'Identité et accès', 'Identität und Zugriff'],
        ['Enforcement lab', 'प्रवर्तन प्रयोगशाला', 'Laboratorio de controles', 'Laboratoire de contrôle', 'Kontrolllabor'],
        ['Ask Session Enterprise', 'Session Enterprise से पूछें', 'Pregunta a Session Enterprise', 'Demandez à Session Enterprise', 'Session Enterprise fragen'],
        ['AI intelligence', 'एआई विश्लेषण', 'Análisis de IA', 'Analyse IA', 'KI-Analyse'],
        ['Incident cases', 'घटना मामले', 'Casos de incidentes', 'Dossiers d’incidents', 'Vorfallsakten'],
        ['Behavioral identity', 'व्यवहारिक पहचान', 'Identidad conductual', 'Identité comportementale', 'Verhaltensidentität'],
        ['Workspace settings', 'वर्कस्पेस सेटिंग्स', 'Configuración del espacio', 'Paramètres de l’espace', 'Arbeitsbereichseinstellungen'],
        ['Organization details', 'संगठन का विवरण', 'Datos de la organización', 'Informations de l’organisation', 'Organisationsangaben'],
        ['Organization name', 'संगठन का नाम', 'Nombre de la organización', 'Nom de l’organisation', 'Organisationsname'],
        ['Industry', 'उद्योग', 'Sector', 'Secteur', 'Branche'],
        ['Country', 'देश', 'País', 'Pays', 'Land'],
        ['Time zone', 'समय क्षेत्र', 'Zona horaria', 'Fuseau horaire', 'Zeitzone'],
        ['Team size', 'टीम का आकार', 'Tamaño del equipo', 'Taille de l’équipe', 'Teamgröße'],
        ['Save workspace details', 'विवरण सहेजें', 'Guardar datos', 'Enregistrer les informations', 'Angaben speichern'],
        ['Workspace details saved.', 'वर्कस्पेस विवरण सहेजा गया।', 'Datos guardados.', 'Informations enregistrées.', 'Angaben gespeichert.'],
        ['Open security overview →', 'सुरक्षा अवलोकन →', 'Abrir resumen de seguridad →', 'Ouvrir la vue de sécurité →', 'Sicherheitsübersicht öffnen →'],
        ['Workspace setup checklist', 'वर्कस्पेस सेटअप सूची', 'Lista de configuración', 'Liste de configuration', 'Einrichtungscheckliste'],
        ['Read only', 'केवल पढ़ें', 'Solo lectura', 'Lecture seule', 'Schreibgeschützt'],
        ['Active', 'सक्रिय', 'Activo', 'Actif', 'Aktiv'],
        ['Search', 'खोजें', 'Buscar', 'Rechercher', 'Suchen'],
        ['Filter', 'फ़िल्टर', 'Filtrar', 'Filtrer', 'Filtern'],
        ['Cancel', 'रद्द करें', 'Cancelar', 'Annuler', 'Abbrechen'],
        ['Stop', 'रोकें', 'Detener', 'Arrêter', 'Stoppen'],
        ['New chat', 'नई बातचीत', 'Nueva conversación', 'Nouvelle discussion', 'Neuer Chat'],
        ['General Chat', 'सामान्य बातचीत', 'Chat general', 'Discussion générale', 'Allgemeiner Chat'],
        ['Workspace Analyst', 'वर्कस्पेस विश्लेषक', 'Analista del espacio', 'Analyste de l’espace', 'Arbeitsbereichsanalyst'],
        ['Live session signals', 'लाइव सत्र संकेत', 'Señales de sesión', 'Signaux de session', 'Aktuelle Sitzungssignale'],
        ['Signal', 'संकेत', 'Señal', 'Signal', 'Signal'],
        ['At sign-in', 'साइन इन पर', 'Al iniciar sesión', 'À la connexion', 'Bei Anmeldung'],
        ['Right now', 'अभी', 'Ahora', 'Maintenant', 'Jetzt'],
        ['Reading', 'स्थिति', 'Estado', 'État', 'Status'],
        ['Verify your session', 'अपना सत्र सत्यापित करें', 'Verifica tu sesión', 'Vérifiez votre session', 'Sitzung bestätigen'],
        ['Session verification required', 'सत्र सत्यापन आवश्यक', 'Verificación requerida', 'Vérification requise', 'Sitzungsbestätigung erforderlich'],
        ['Verify with a passkey', 'पासकी से सत्यापित करें', 'Verificar con clave de acceso', 'Vérifier avec une clé d’accès', 'Mit Passkey bestätigen'],
        ['Cancel verification', 'सत्यापन रद्द करें', 'Cancelar verificación', 'Annuler la vérification', 'Bestätigung abbrechen'],
        ['Intelligence studio', 'विश्लेषण केंद्र', 'Estudio de análisis', 'Centre d’analyse', 'Analysezentrum'],
        ['Research comparison', 'शोध तुलना', 'Comparación de investigación', 'Comparaison de recherche', 'Forschungsvergleich'],
        ['Preview changes', 'बदलाव का पूर्वावलोकन', 'Vista previa de cambios', 'Aperçu des modifications', 'Änderungen prüfen'],
        ['Publish policy', 'नीति प्रकाशित करें', 'Publicar política', 'Publier la politique', 'Richtlinie veröffentlichen'],
        ['Load research preset', 'शोध प्रीसेट लोड करें', 'Cargar ajuste de investigación', 'Charger le préréglage de recherche', 'Forschungsvorgabe laden'],
    ];
    rows.push(
        ['Good to see you.', 'आपका स्वागत है।', 'Qué gusto verte.', 'Heureux de vous revoir.', 'Schön, Sie zu sehen.'],
        ['A little verification. A lot of peace of mind.', 'थोड़ा सत्यापन। पूरा भरोसा।', 'Una verificación. Más tranquilidad.', 'Une vérification. Plus de sérénité.', 'Kurz bestätigen. Sicher weiterarbeiten.'],
        ['YOUR WORKSPACE, PROTECTED', 'आपका वर्कस्पेस, सुरक्षित', 'TU ESPACIO, PROTEGIDO', 'VOTRE ESPACE, PROTÉGÉ', 'IHR ARBEITSBEREICH, GESCHÜTZT'],
        ['Sign in to workspace', 'वर्कस्पेस में साइन इन करें', 'Entrar al espacio de trabajo', 'Accéder à l’espace de travail', 'Im Arbeitsbereich anmelden'],
        ['Sign in with a passkey', 'पासकी से साइन इन करें', 'Entrar con clave de acceso', 'Connexion avec une clé d’accès', 'Mit Passkey anmelden'],
        ['What’s moving?', 'क्या चल रहा है?', '¿Qué está pasando?', 'Que se passe-t-il ?', 'Was bewegt sich?'],
        ['Live security overview for your workspace and connected websites.', 'आपके वर्कस्पेस और जुड़ी वेबसाइटों की लाइव सुरक्षा स्थिति।', 'Seguridad en directo de tu espacio y sitios conectados.', 'Vue de la sécurité de votre espace et des sites connectés.', 'Live-Sicherheitsübersicht für Ihren Arbeitsbereich und verbundene Websites.'],
        ['Inspect this session', 'इस सत्र का निरीक्षण करें', 'Inspeccionar esta sesión', 'Inspecter cette session', 'Diese Sitzung prüfen'],
        ['Edit policy', 'नीति बदलें', 'Editar política', 'Modifier la politique', 'Richtlinie bearbeiten'],
        ['Active sessions', 'सक्रिय सत्र', 'Sesiones activas', 'Sessions actives', 'Aktive Sitzungen'],
        ['Elevated risk', 'बढ़ा हुआ जोखिम', 'Riesgo elevado', 'Risque élevé', 'Erhöhtes Risiko'],
        ['Policy interventions', 'नीति हस्तक्षेप', 'Intervenciones de política', 'Interventions de politique', 'Richtlinieneingriffe'],
        ['Website sessions', 'वेबसाइट सत्र', 'Sesiones de sitios web', 'Sessions des sites', 'Website-Sitzungen'],
        ['Session active', 'सत्र सक्रिय', 'Sesión activa', 'Session active', 'Sitzung aktiv'],
        ['Policy activity', 'नीति गतिविधि', 'Actividad de políticas', 'Activité des politiques', 'Richtlinienaktivität'],
        ['Sign-in activity', 'साइन इन गतिविधि', 'Actividad de acceso', 'Activité de connexion', 'Anmeldeaktivität'],
        ['Enforcement outcomes', 'प्रवर्तन परिणाम', 'Resultados de controles', 'Résultats des contrôles', 'Kontrollergebnisse'],
        ['Recent activity', 'हाल की गतिविधि', 'Actividad reciente', 'Activité récente', 'Letzte Aktivitäten'],
        ['Latest audit events', 'नवीनतम ऑडिट घटनाएँ', 'Últimos eventos de auditoría', 'Derniers événements d’audit', 'Neueste Prüfereignisse'],
        ['Workspace sessions', 'वर्कस्पेस सत्र', 'Sesiones del espacio', 'Sessions de l’espace', 'Arbeitsbereichssitzungen'],
        ['No policy events in this period.', 'इस अवधि में कोई नीति घटना नहीं।', 'No hay eventos de políticas en este período.', 'Aucun événement de politique sur cette période.', 'Keine Richtlinienereignisse in diesem Zeitraum.'],
        ['No workspace sign-ins in this period.', 'इस अवधि में कोई साइन इन नहीं।', 'No hay accesos en este período.', 'Aucune connexion sur cette période.', 'Keine Anmeldungen in diesem Zeitraum.'],
        ['Allowed', 'अनुमत', 'Permitido', 'Autorisé', 'Erlaubt'],
        ['Interventions', 'हस्तक्षेप', 'Intervenciones', 'Interventions', 'Eingriffe'],
        ['Step-up required', 'अतिरिक्त सत्यापन आवश्यक', 'Verificación adicional', 'Vérification supplémentaire', 'Zusätzliche Bestätigung'],
        ['Restricted', 'प्रतिबंधित', 'Restringido', 'Restreint', 'Eingeschränkt'],
        ['Paused', 'रोका गया', 'En pausa', 'En pause', 'Pausiert'],
        ['Revoked', 'रद्द', 'Revocado', 'Révoqué', 'Widerrufen'],
        ['Other restrictions', 'अन्य प्रतिबंध', 'Otras restricciones', 'Autres restrictions', 'Weitere Einschränkungen'],
        ['Search sessions', 'सत्र खोजें', 'Buscar sesiones', 'Rechercher des sessions', 'Sitzungen suchen'],
        ['Enter your password', 'अपना पासवर्ड दर्ज करें', 'Introduce tu contraseña', 'Saisissez votre mot de passe', 'Passwort eingeben'],
        ['Verify code', 'कोड सत्यापित करें', 'Verificar código', 'Vérifier le code', 'Code bestätigen'],
        ['Verification evidence', 'सत्यापन प्रमाण', 'Evidencias de verificación', 'Preuves de vérification', 'Prüfnachweise'],
        ['Security checks', 'सुरक्षा जाँच', 'Comprobaciones de seguridad', 'Vérifications de sécurité', 'Sicherheitsprüfungen'],
        ['Score of 30 or higher', '30 या अधिक स्कोर', 'Puntuación de 30 o más', 'Score de 30 ou plus', 'Wert von 30 oder höher'],
        ['Past 24 hours', 'पिछले 24 घंटे', 'Últimas 24 horas', 'Dernières 24 heures', 'Letzte 24 Stunden'],
        ['Local environment', 'स्थानीय परिवेश', 'Entorno local', 'Environnement local', 'Lokale Umgebung'],
        ['Continuous verification.', 'निरंतर सत्यापन।', 'Verificación continua.', 'Vérification continue.', 'Kontinuierliche Überprüfung.'],
        ['One session. Many signals.', 'एक सत्र। कई संकेत।', 'Una sesión. Muchas señales.', 'Une session. Plusieurs signaux.', 'Eine Sitzung. Viele Signale.']
    );
    rows.push(
        ['Every request is scored against your baseline.', 'हर अनुरोध की तुलना आपके बेसलाइन से की जाती है।', 'Cada solicitud se compara con tu referencia.', 'Chaque requête est comparée à votre référence.', 'Jede Anfrage wird mit Ihrer Referenz verglichen.'],
        ['Device, network, cadence and behaviour.', 'डिवाइस, नेटवर्क, गति और व्यवहार।', 'Dispositivo, red, ritmo y comportamiento.', 'Appareil, réseau, rythme et comportement.', 'Gerät, Netzwerk, Rhythmus und Verhalten.'],
        ['Show', 'दिखाएँ', 'Mostrar', 'Afficher', 'Anzeigen'],
        ['Hide', 'छिपाएँ', 'Ocultar', 'Masquer', 'Verbergen'],
        ['Show password', 'पासवर्ड दिखाएँ', 'Mostrar contraseña', 'Afficher le mot de passe', 'Passwort anzeigen'],
        ['Hide password', 'पासवर्ड छिपाएँ', 'Ocultar contraseña', 'Masquer le mot de passe', 'Passwort verbergen'],
        ['Choose interface language', 'इंटरफ़ेस की भाषा चुनें', 'Elegir idioma', 'Choisir la langue', 'Sprache wählen']
    );
    rows.push(
        ['Trust,', 'भरोसा,', 'Confianza,', 'La confiance,', 'Vertrauen,'],
        ['in motion.', 'हर पल।', 'en movimiento.', 'en mouvement.', 'in Bewegung.']
    );
    const languages = ['en', 'hi', 'es', 'fr', 'de'];
    const dictionary = new Map(rows.map(row => [row[0], row]));
    const original = new WeakMap();
    const excluded = 'script, style, pre, code, textarea, input, [data-language-switch], [data-thread], [data-ask-bot-thread], .nav-user, .workspace-switch, .forensic-table';
    let language = 'en';
    try {
        const saved = localStorage.getItem('sessionlock-language');
        if (languages.includes(saved)) language = saved;
    } catch { /* Interface switching also works without browser storage. */ }

    function translate(root) {
        const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        let node;
        while ((node = walker.nextNode())) {
            if (node.parentElement?.closest(excluded)) continue;
            const current = node.textContent;
            let source = original.get(node);
            if (dictionary.has(current.trim())) source = current;
            if (!source) continue;
            const sourceRow = dictionary.get(source.trim());
            if (!sourceRow.includes(current.trim())) {original.delete(node); continue;}
            original.set(node, source);
            const row = dictionary.get(source.trim());
            const translated = source.replace(source.trim(), row[languages.indexOf(language)]);
            if (translated !== current) node.textContent = translated;
        }
    }

    function choose(code) {
        if (!languages.includes(code)) return;
        language = code;
        try {localStorage.setItem('sessionlock-language', language);} catch { /* Optional persistence. */ }
        apply();
    }
    function apply() {
        document.documentElement.lang = language;
        document.querySelectorAll('[data-language-code]').forEach(button => {
            button.setAttribute('aria-pressed', String(button.dataset.languageCode === language));
        });
        translate(document.body);
        for (const element of document.querySelectorAll('[placeholder], [aria-label], [title]')) {
            if (element.closest('[data-thread], [data-ask-bot-thread], pre, code')) continue;
            for (const attribute of ['placeholder', 'aria-label', 'title']) {
                const current = element.getAttribute(attribute);
                if (!current) continue;
                const row = dictionary.get(current) || rows.find(values => values.includes(current));
                if (row) element.setAttribute(attribute, row[languages.indexOf(language)]);
            }
        }
        window.dispatchEvent(new CustomEvent('sessionlock:language', {detail: {language}}));
    }
    document.querySelectorAll('[data-language-code]').forEach(button => {
        button.addEventListener('click', () => {
            choose(button.dataset.languageCode);
            const menu = button.closest('[data-language-switch]');
            menu.open = false;
            menu.querySelector('summary').focus();
        });
    });
    document.addEventListener('click', event => {
        document.querySelectorAll('[data-language-switch][open]').forEach(menu => {
            if (!menu.contains(event.target)) menu.open = false;
        });
    });
    document.addEventListener('keydown', event => {
        if (event.key !== 'Escape') return;
        document.querySelectorAll('[data-language-switch][open]').forEach(menu => {
            menu.open = false; menu.querySelector('summary').focus();
        });
    });
    window.addEventListener('storage', event => {if (event.key === 'sessionlock-language') choose(event.newValue || 'en');});
    let queued = false;
    new MutationObserver(changes => {
        if (language === 'en' || queued || !changes.some(change => !change.target.parentElement?.closest(excluded))) return;
        queued = true;
        requestAnimationFrame(() => {queued = false; translate(document.body);});
    }).observe(document.body, {subtree:true, childList:true, characterData:true});
    apply();
})();
