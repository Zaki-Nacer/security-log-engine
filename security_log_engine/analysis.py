from collections import defaultdict

class Analyseloger:
    def __init__(self, blacklist, threshold):
        self.blacklist = frozenset(blacklist)
        self.threshold = threshold
        self.total_logs= 0

        self.compteurs_par_niveau: defaultdict[str, int] = defaultdict(int)
        self.ip_actives: set[str] = set()
        self.ip_erreur: set[str] = set()
        self.echecs_par_couple: defaultdict[tuple[str, str], int] = defaultdict(int)    
    def analyser_flux(self,logs):
        # Méthode qui va coordonné les autres fonctions pour produire un itérateur de message, cette fonction va recevoir les éléments du module 2
        pass
    
    def mettre_à_jour(self,logs):
        #Actualise toutes les stats qu'on regarde donc  : total_log,ip_actives, ip_erreur
        pass
    
    def detecter_force_brut(self,log):
        # Actualise les echecs de couple concerné par la log et renvoie un tupple (nb_echecs, alerte) avec alerte = None si aucune est produite
        pass

    def preparer_resultat(self,log, nb_echecs,alerte):
        #Compare l'IP courante à la blacklist et renvoie un dict de résulat
        pass

    def comparer_ip(self):
        #Après la dernière log on calcule les 4 opérations entre IP actives et blacklisté. On renvoie un dict contenant les ensemble obtenus
        pass

    def construire_bilan(self,comparaison):
        #Rassemble tout les attribut sous la forme d'un dictionnaire et le return
        pass
