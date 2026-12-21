## COSA E' UN PACKER

Un packer è uno strumento di manipolazione binaria post-compilazione che riceve in input un programma eseguibile (.exe, .dll, ELF) e genera un nuovo binario in cui il payload originale viene compresso e cifrato simultaneamente. La sua esistenza deriva dalla necessità di eludere l'analisi in memoria degli engine antivirus, mantenendo il contenuto dell'eseguibile offuscato fino al momento dell'esecuzione.
Allo stato dell'arte, un packer agisce come un incapsulatore (o protector) che altera la struttura statica del file e il suo flusso di esecuzione, operando attraverso due fasi meccaniche distinte:

1. Fase Statica (Packing Time)
Il packer disseziona il file originale e ne altera gli header (ELF o PE) per eseguire tre operazioni fondamentali:

- Cifratura e compressione: le sezioni originali (codice, dati e risorse) vengono sottoposte ad algoritmi crittografici e di compressione, trasformando opcode e dati in un blocco ad altissima entropia.

- Iniezione dello Stub: un frammento di codice assembly indipendente (lo stub o loader) viene iniettato nel file. Questo può avvenire creando una nuova sezione dedicata o sfruttando le cave di allineamento (codecave o spazi vuoti) tra i segmenti esistenti.

- Dirottamento dell'Entry Point: l'indirizzo di ingresso originale del binario (OEP - Original Entry Point),cioe' il campo e_entry nell'ELF Header, viene sovrascritto. Il nuovo Entry Point punterà direttamente allo stub, garantendo che al momento del lancio l'OS ceda il controllo a quest'ultimo.

2. Fase Dinamica (Runtime & Unpacking)
Quando il nuovo binario viene eseguito, il kernel mappa in memoria i suoi segmenti che si trovano già fisicamente in uno stato compresso e cifrato sul disco. A quel punto lo stub prende il controllo della CPU per decifrare e decomprimere il payload al volo direttamente in RAM, ripristinando il codice originale prima di cedergli l'esecuzione:

- Elevazione dei privilegi di memoria: lo stub invoca le system call di gestione della memoria (es. mprotect su Linux o VirtualProtect su Windows) per alterare i flag di protezione delle pagine, passando da permessi di sola Lettura/Esecuzione (RX) a permessi di Scrittura (RWX).

- Ricostruzione del Payload: lo stub itera sulle sezioni cifrate mappate in memoria, applicando l'algoritmo inverso per decrittografarle e decomprimerle in-place.

- Risoluzione Dinamica delle dipendenze: se l'eseguibile utilizza librerie dinamiche, lo stub deve occuparsi di ricostruire le tabelle di reindirizzamento (IAT in ambiente PE, GOT/PLT in ambiente ELF). Poiché il file su disco era cifrato, il loader del kernel non ha potuto effettuare il linking dinamico delle funzioni esterne.

- Salto all'OEP e consegna: terminata la ricostruzione, lo stub ripristina i permessi di memoria originali per rispettare i vincoli di sicurezza (W^X), cancella le proprie tracce e le chiavi dai registri, per poi eseguire un salto incondizionato (JMP/CALL) all'OEP originale. Il programma originale viene infine eseguito in maniera del tutto identica a come avrebbe fatto prima di passare attraverso il packer. 

# Evoluzione SOTA (State of the Art)
I packer moderni superano la semplice compressione o i cifrari lineari, implementando meccanismi di software protection concepiti per confondere le euristiche degli analisti e dei debugger:

- Code virtualization: lo stub non contiene istruzioni hardware native, ma implementa una Virtual Machine integrata con un set di istruzioni (ISA) proprietario e randomizzato per ogni processo di packing. Parti critiche del codice originale vengono tradotte in questo bytecode incomprensibile ai classici disassemblatori.

- Metamorfismo dello stub: il codice dello stub muta strutturalmente ad ogni esecuzione del packer. Utilizza l'alterazione del Control-Flow Graph (CFG), la dead-code insertion e la sostituzione polimorfica delle istruzioni (es. xor rax, rax sostituito da sub rax, rax) per impedire la creazione di firme crittografiche (signature) statiche.

- Anti-Tampering & Anti-Debugging avanzato: lo stub integra controlli ostili continui; interroga i registri hardware di debug (es. DR0-DR7), utilizza misurazioni temporali precise (es. istruzione rdtsc) per rilevare scostamenti di latenza tipici delle virtual machine o degli hypervisor, e verifica l'integrità del proprio codice in RAM per impedire il dumping della memoria decifrata.


## DEFINIZIONE E STRUTTURA DI UN ESEGUIBILE ELF

Il formato ELF (Executable and Linkable Format) è una specifica di formato dei files binari,lo standard architetturale de facto di disposizione dei dati del binario nei sistemi operativi UNIX-like (Linux, *BSD, Solaris).I sistemi UNIX like condividono l'adesione concettuale agli standard POSIX / Single UNIX Specification: il modello di permessi basato su UID/GID, la filosofia "everything is a file" (astrazione di periferiche, socket e pipe come descrittori di file), le system call fondamentali per la gestione dei processi (fork, execve, wait) e l'adozione universale del formato ELF come standard per i binari eseguibili e le librerie condivise. È definito nelle specifiche System V Application Binary Interface (si pronuncia "System Five" in riferimento alla System V Release 4 - SVR4, lo standard industriale definito da AT&T UNIX su cui si basano le moderne specifiche ELF e le ABI dei sistemi UNIX-like). I programmi che leggono o generano files in formato ELF(compilatori, linker, kernel) sono scritti in C o C++, ma il file ELF in sé è solo una sequenza strutturata di byte grezzi su disco.
Non si tratta di un semplice contenitore di codice macchina, ma di un database relazionale strutturato che fornisce al sistema operativo e al linker dinamico tutte le topografie di memoria e i metadati necessari per caricare ed eseguire un processo, oppure per collegare moduli oggetto multipli.

Il concetto cardine per padroneggiare l'architettura ELF è il Dual View Paradigm: non si tratta di strutture fisiche separate o duplicate sul disco, ma di una duplice proiezione logica dei medesimi byte. Le stesse identiche sezioni binarie vengono lette attraverso due chiavi di accesso differenti: il linker le analizza come sezioni distinte tramite la Section Header Table (vista ad intestazioni di sezione), mentre il kernel del sistema operativo le ignora completamente e legge i medesimi bytes aggregandoli in segmenti di memoria tramite la Program Header Table (vista ad intestazioni di programma).

- Linking View (vista per Sezioni): utilizzata da linker (ld), assembler e tool di analisi (es. objdump, readelf). Divide il file in Sezioni logiche (codice, dati inizializzati, tabelle di stringhe).

- Execution View (vista per Segmenti): utilizzata esclusivamente dal loader del kernel Linux (fs/binfmt_elf.c) al momento dell'esecuzione. Ignora del tutto le sezioni e divide il file in segmenti di memoria mappabili (Program Headers).

STRUTTURA ESEMPIO DI UN FILE ELF

+---------------------------------------------------+
|                  ELF Header64                     |
+---------------------------------------------------+
|               Program Header Table                |
|  - PT_LOAD (Codice / Read-Exec)                   |
|  - PT_LOAD (Dati / Read-Write)                    |
|  - PT_NOTE / PT_DYNAMIC / ...                     |
+---------------------------------------------------+
|                  Sezioni del Binario              |
|  (.text, .rodata, .data, .bss, ecc.)              |
+---------------------------------------------------+
|               Section Header Table                |
+---------------------------------------------------+

Tutto in un file ELF a 64-bit fa riferimento ai tipi di base definiti nella libreria <elf.h>, come Elf64_Addr (8 byte), Elf64_Off (8 byte), Elf64_Word (4 byte), Elf64_Half (2 byte).
I tipi base della libreria <elf.h> non sono concetti astratti, ma tipi interi primitivi(basicamente degli uint64, uint32, uint16) definiti in C tramite typedef per garantire la rigorosa portabilità cross-platform delle dimensioni (es. typedef uint64_t Elf64_Addr, typedef uint16_t Elf64_Half, typedef uint64_t Elf64_Off).

I byte dell'eseguibile binario sul disco sono una sequenza continua di bit: partendo dal byte 0x0, iniziano con l'ELF Header(i primi 64 bytes), poi c'e' la Program Header Table(organizzata in Segmenti,che iniziano tipicamente dopo l'header all' offset 0x40), poi blocchi di dati grezzi (il corpo enorme del binario costituito dalle istruzioni macchina del codice(.text), le costanti(.rodata), le variabili inizializzate(.data) e quelle non inizializzate o inizializzate a zero(.bss)),e infine la Section Header Table(organizzata in Sezioni,collocate alla fine assoluta del fine sul disco).
Fisicamente le due Table sono array contigui di byte memorizzati nel file binario, disposti rigidamente secondo i layout geometrici delle strutture dati in C. Rappresentano blocchi di dati binari interpretati dal software in base a offset fissi.
Le tabelle (Elf64_Shdr e Elf64_Phdr) dunque non sono i dati stessi, ma gli indici descrittivi (i metadati) che dicono al software come interpretare i byte grezzi del file.

* **ELF Header (Elf64_Ehdr):** occupa 64 bytes ed e' situato sempre all'offset 0x0 del file. È la "stele di Rosetta" che rappresenta il punto di partenza per l'analisi statica della struttura del file ,descrivendo dove trovare il resto delle tabelle.
  Componenti chiave dell'header:
  - e_ident[16]: i primi 4 byte(0-3) sono il Magic Number (\x7F E L F). 127 (\x7f) e' il primo byte perché storicamente (nel design dei vecchi sistemi Unix e nei loader a.out/ELF) il valore 0x7F non è un carattere ASCII stampabile (corrisponde al carattere DEL,i printable vanno da 32 a 126), scelto appositamente per impedire che il sistema tentasse di interpretare ed eseguire file di testo ASCII o binari corrotti come script di shell, bloccando immediatamente l'esecuzione prima di analizzare i caratteri alfabetici successivi (E, L, F). I successivi bytes indicano la classe (32 (01) o (64) 02 bit, byte 4), l'endianness (LSB (01)/MSB(02), byte 5) e la versione dell'ABI. Per esempio l'e_ident di un ELF per un architettura little endian a 64 bit con ultima versione ABI assume questa configurazione hex esatta: \x7f \x45 \x4c \x46 \x02 \x01 \x01 \x00 \x00 \x00 \x00 \x00 \x00 \x00 \x00 \x00.
        \x7f\x45\x4c\x46: Magic Number (\x7FELF).
        \x02: Classe (ELFCLASS64 = 64-bit).
        \x01: Endianness (ELFDATA2LSB = Little Endian).
        \x01: Versione ELF (EV_CURRENT).
        \x00: OS/ABI (ELFOSABI_SYSV).
        \x00 - \x00: Byte di padding ed estensione ABI non utilizzati.
  
  - e_type: definisce il ruolo del file (ET_REL = 1, ET_EXEC = 2, ET_DYN = 3, ET_CORE = 4).
  ET_EXEC indica un eseguibile ad indirizzo base fisso, deprecato per ragioni di sicurezza,mentre ET_DYN (Position Independent Executable - PIE) rappresenta lo standard moderno.
  ET_CORE indica un file di dump della memoria generato dal kernel Linux quando un processo va in crash irreversibile (es. Segmentation Fault, SIGABRT). Contiene l'istantanea esatta dello stato dei registri della CPU, dello stack, dell'heap e delle aree di memoria del processo al momento della morte, impiegato dai debugger (come GDB) per l'analisi post-mortem. ET_REL e' il tipo dei file oggetti .o in cui non sono ancora risolti gli indirizzi di tutti i simboli esterni al sorgente dell'eseguibile(es. funzioni importate).
  
  - e_machine: l'architettura target (per x86-64 è EM_X86_64 = 0x3E).Esistono decine di varianti standardizzate nelle specifiche ELF per identificare l'architettura hardware di destinazione (es. EM_386 = 3 per x86 a 32-bit, EM_X86_64 = 62 per AMD64/Intel 64, EM_ARM = 40, EM_AARCH64 = 183, EM_RISCV = 243).
  
  - e_entry: indirizzo virtuale (o l'offset nel caso di PIE) del punto di ingresso iniziale (OEP - Original Entry Point),cioe' della prima istruzione da cui la CPU deve iniziare l'esecuzione. Se compilo un programma C affidandomi alla toolchain standard della libc(GCC/Clang) senza definire un entrypoint custom _start, il linker imposta automaticamente e_entry in modo che punti a un simbolo chiamato _start, un frammento di codice assembly fornito dal C Runtime (precisamente dal file oggetto di sistema crt1.o) e include automaticamente i moduli oggetto di avvio della libreria standard (crt1.o, crti.o, ecc.). Il simbolo _start (contenuto in crt1.o) è il vero punto d'ingresso fisico del processo: allinea lo stack pointer (RSP) a 16 byte e pulisce i registri,si occupa di inizializzare l'ambiente di runtime del C, invoca __libc_start_main, la quale raccoglie gli argomenti della shell per formare argc e argv e esegue i costruttori globali ,e infine chiama la funzione main(). Di conseguenza, in questi casi e_entry punta direttamente all'indirizzo del simbolo _start fornito dalla libc.
  
  - e_phoff: offset fisici assoluti dal byte 0x0 in cui inizia la Program Header Table.
  - e_phnum: numero di entry presenti nella Program Header Table.
  - e_shoff e e_shnum: offset e conteggio delle Section Headers.

* **La Program Header Table** è un array separato di strutture (Elf64_Phdr) che funge da mappa per il kernel: il kernel usa questa mappa per sapere quali segmenti mappare nella memoria fisica/virtuale tramite il loader del kernel (fs/binfmt_elf.c). e con quali permessi di esecuzione.
L'Execution View e' un array di strutture (56 byte ciascuna) situate immediatamente dopo l'ELF Header. Perché 56 e non 64 byte? Perché la somma esatta degli 8 campi che la compongono ammonta a 56 byte:
- p_type (Elf64_Word) = 4 byte
- p_flags (Elf64_Word) = 4 byte
- p_offset (Elf64_Off) = 8 byte
- p_vaddr (Elf64_Addr) = 8 byte
- p_paddr (Elf64_Addr) = 8 byte
- p_filesz (Elf64_Xword) = 8 byte
- p_memsz (Elf64_Xword) = 8 byte
- p_align (Elf64_Xword) = 8 byte 
Tutti i campi a 8 byte si trovano già su offset multipli di 8, quindi non è necessario alcun padding strutturale per portarla a 64 byte.

- p_type: il tipo di segmento. Il più importante è PT_LOAD, unico tipo di segmento mappato in memoria dal kernel tramite system call mmap. Un eseguibile contiene tipicamente più segmenti PT_LOAD. Lo standard per binari semplici è almeno 2(Binari ELF tradizionali Non-PIE o vecchie toolchain: un PT_LOAD RX che contiene codice (.text), header e dati di sola lettura (.rodata),e un altro RW che contiene variabili globali modificabili e stato del programma(.data,.bss)) o 3-4 (Binari ELF moderni x86-64 con toolchain gcc/clang moderni, PIE e RELRO attivo: un PT_LOAD in sola lettura per Header ELF, Program Header Table e sezioni di sola lettura primarie(.rodata), uno RX esclusivamente per le istruzioni eseguibili(.text,.init,.fini,.plt),uno in sola lettura per le sezioni protette da RELRO (ReadOnly Relocation), come la .got dopo l'inizializzazione del linker dinamico e infine uno RW per variabili globali scrivibili(.data, .bss)). Altri tipi critici sono PT_INTERP (contiene il percorso del linker dinamico, es. /lib64/ld-linux-x86-64.so.2) ,PT_DYNAMIC (metadati per il linking a runtime) e PT_NOTE.

- p_offset: l'offset in byte dell'inizio del segmento misurato rigorosamente a partire dall'inizio assoluto del file ELF su disco (offset 0x0).

- p_vaddr: indirizzo virtuale in RAM a cui il segmento deve essere mappato nello spazio di indirizzamento virtuale del processo gestito dalla MMU (Memory Management Unit) del kernel.

- p_filesz: numero di bytes occupati dal segmento sul disco.

- p_memsz: i byte da riservare in RAM, cioe' la dimensione occupata dal segmento in memoria. Se p_memsz > p_filesz, la differenza viene allocata ed azzerata dal kernel: è il meccanismo con cui nasce in ram la sezione .bss che contiene  dati non inizializzati, che non occupano spazio su disco per non sprecare byte. Le variabili globali non inizializzate o inizializzate a zero non necessitano di occupare spazio fisico sul disco rigido (non ha alcun senso salvare megabytes di zeri nel file eseguibile).

- p_flags: permessi del segmento per la Memory Management Unit (MMU)(PF_X (1), PF_W (2), PF_R (4)). Perché ogni segmento può avere permessi differenti? Nei sistemi moderni la protezione della memoria opera a livello di pagina (4 KB) tramite le tabelle delle pagine della CPU. Isolare il codice eseguibile (RX) dai dati modificabili (RW) e dalle costanti (R) impedisce vulnerabilità critiche come l'esecuzione di codice iniettato nello stack o nell'heap (implementando la regola di sicurezza W XOR X). Ogni segmento PT_LOAD possiede i suoi permessi specifici (p_flags) proprio per consentire al kernel di applicare una protezione differenziata alle varie aree della memoria del processo. Le p_flags sono una maschera di bit combinata in OR logico: PF_X (1), PF_W (2), PF_R (4). Un segmento leggibile ed eseguibile avrà ad esempio PF_R | PF_X (4 + 1 = 5).
I permessi sono dichiarati a livello logico nei segmenti nell'ELF, ma vengono applicati fisicamente a livello di singola pagina (4KB) dalla CPU: l'ELF specifica nel PT_LOAD del Program Header i permessi che desidera per quel macro-blocco (es. PF_R | PF_X),il kernel legge questa richiesta, calcola quante pagine da 4096 byte servono per ospitare quel segmento e chiama mmap.
La MMU (l'hardware della CPU) ignora totalmente cosa sia un file ELF o un segmento. Lei opera solo sulle Page Tables. Il kernel, quindi, prende i permessi del segmento ELF e li salva sui bit di protezione di ciascuna pagina fisica da 4KB che compone quel segmento. Ecco perché il linker allinea rigorosamente i segmenti a multipli della dimensione di una pagina (campo p_align a 0x1000): se un segmento di codice RX e un segmento di dati RW finissero a cavallo della stessa pagina fisica da 4KB, la MMU andrebbe in tilt non potendo assegnare permessi doppi alla stessa pagina, e il kernel sarebbe costretto a dare permessi RWX all'intera pagina, distruggendo la sicurezza.
Se un segmento richiede la mappatura di una quantità di byte non multipla di 4096, il sistema arrotonda per eccesso al confine di pagina successivo, riempiendo lo spazio residuo non utilizzato con degli zeri. Un payload da 1 a 4096 byte occupa fisicamente una singola pagina, mentre un payload da 4097 a 8192 byte forza tassativamente l'allocazione di due pagine contigue.

- p_align: granularità di allineamento, solitamente la dimensione della pagina di memoria (es. 0x1000 per 4KB o 0x200000 per le Huge Pages). La specifica ABI impone che p_vaddr % p_align sia uguale a p_offset % p_align. Questo significa che il segmento ha lo stesso identico offset interno alla pagina sia su disco che in memoria virtuale. Chi decide la granularità dell'allineamento? Il linker (es. ld), che si attiene ai vincoli dell'architettura hardware e del sistema operativo (solitamente la dimensione della pagina di memoria virtuale del kernel, che su x86-64 è standard a 4096 byte / 0x1000).

Quindi Elf64_Phdr è la definizione della singola struttura (il singolo record di 56 byte). La Program Header Table è un array contiguo di queste strutture. Ciascuna di esse possiede il suo campo p_type (che specifica se si tratta di PT_LOAD, PT_DYNAMIC, PT_NOTE ecc.).
I Segmenti PT_LOAD della Execution View non trovano corrispondenza 1:1 nelle diverse componenti(singole righe o sezioni) in cui e' diviso il sorgente Assembly o il codice C. Nel codice assembly direttive come .data o. text servono a suddividere logicamente il codice. Il compilatore e l'assembler traducono queste direttive in sezioni all'interno del file oggetto .o. Il linker, successivamente, prende queste sezioni e le raggruppa in macro-blocchi chiamati segmenti (PT_LOAD), definiti in base base alla compatibilità dei permessi di memoria definiti dalle specifiche ELF,cioe' le p_flags lette dalla MMU:
- sezioni con permessi di sola lettura ed esecuzione (.init, .text, .fini, .rodata) confluiscono nel segmento PT_LOAD con flag PF_R | PF_X.
- sezioni con permessi di lettura e scrittura (.data, .bss, .init_array, .fini_array, .got) confluiscono nel segmento PT_LOAD con flag PF_R | PF_W.
Questo ovviamente vale anche per sezioni di file sorgente diversi: per es. tutte le .text di tutti i file .o differenti vengono fuse insieme in un'unica grande sezione .text continua, che finisce nello stesso PT_LOAD eseguibile.

Le sezioni in cui e' diviso un file sorgente .s (tramite direttive come .text o .data) hanno una corrispondenza diretta solo nella Linking View, ma vengono completamente appiattite e perse nella Execution View. Nella Linking View le sezioni .text scritte nel .s vengono conservate dall'assembler nel file oggetto .o e poi fuse dal linker nella Section Header Table dell'eseguibile finale. Se apro il binario con readelf -S, vedro' esattamente ogni singola sezione.
Al kernel invece non importa nulla delle sezioni. Il kernel vede solo i PT_LOAD (i segmenti). Il linker prende la sezione .text, la sezione .rodata, ecc., e le fonde brutalmente dentro un unico segmento PT_LOAD con permessi RX (Read-Execute). Di conseguenza, a livello di Program Headers (Execution View), le singole sezioni del sorgente scompaiono come entità distinte: esistono solo blocchi continui di memoria gestiti dalla MMU.

* **La Section Header Table** , generalmente posta alla fine del file fisico, è un array di strutture (Elf64_Shdr) che funge da mappa logica: il linker usa questa mappa per sapere cosa sta manipolando. Il kernel invece ignora completamente questa tabella; serve a GDB, objdump o a un packer per mappare il significato logico dei byte. Ogni header descrive una Sezione. Un segmento PT_LOAD è quasi sempre un aggregato di più sezioni contigue.
Nel file oggetto (.o / ET_REL) esistono solo le Sezioni. La Program Header Table non esiste fisicamente e non ci sono segmenti, semplicemente perché un file oggetto non è progettato per essere mappato in RAM e mandato in esecuzione dal kernel.Nell'eseguibile finale (a.out / ET_DYN o ET_EXEC) esistono invece contemporaneamente sia sezioni che segmenti: i segmenti si trovano all'inizio (dettati dalla Program Header Table) per permettere al kernel di caricare il processo. le sezioni rimangono come appendici descrittive alla fine del file (nella Section Header Table).
Il dettaglio fondamentale è che il kernel ignora totalmente le sezioni nell'a.out. Sono lì esclusivamente come cortesia del linker per permettere a disassemblatori (objdump), debugger (gdb) o tool di analisi (readelf -S) di mappare simbolicamente il binario. Se prendo il mio a.out e lancio il comando strip -s a.out, disintegro e rimuovo fisicamente buona parte della Section Header Table e delle symbol tables dal disco: l'eseguibile peserà meno, objdump diventerà quasi cieco, ma il programma continuerà a funzionare perfettamente, perché il kernel legge unicamente i segmenti.

Sezioni fondamentali della Section View:
- .text: il codice assembly eseguibile (mappato nel PT_LOAD con permessi RX).

- .rodata: dati di sola lettura, come costanti ,literal string o tabelle di salto degli switch (permessi R).

- .data: variabili globali(file-scope) o statiche(cioe' locali a una funzione o static a livello di file) entrambe inizializzate a valori non nulli (mappato nel PT_LOAD con permessi RW).

- .bss (Block Started by Symbol): variabili statiche o globali non inizializzate o inizializzate a zero. Lo standard C (ISO C) garantisce rigorosamente che qualsiasi variabile con static storage duration (sia essa globale o dichiarata static) che non viene inizializzata esplicitamente dallo sviluppatore debba essere inizializzata automaticamente a zero all'avvio del programma (0 per gli interi, 0.0 per i float, NULL per i puntatori).Fisicamente sul disco, nel file eseguibile,la sezione .bss non occupa spazio,quindi ha sh_type = SHT_NOBITS. Esiste solo come metadato descrittivo in RAM(p_memsz > p_filesz). Quando il kernel mappa il segmento in memoria tramite mmap, legge la differenza tra p_memsz e p_filesz e alloca ed azzera fisicamente blocchi di RAM (zero-fill pages). Quindi sul disco è solo un'istruzione di dimensione per la MMU, mentre in RAM diventa materia effettiva. A livello di Section Header Table la sezione .bss è contrassegnata dal tipo SHT_NOBITS, un flag esplicito che dice al linker e ai tool di analisi che questa sezione non occupa byte fisici nel file, confermando ulteriormente quanto indicato dai Program Headers.

- .symtab (Symbol Table): un array contiguo di struct Elf64_Sym,ciascuna delle quali e' di 24 bytes ed equivale ad un entry,cioe' un simbolo della tabella. Elenca tutti i simboli definiti o referenziati nel modulo (funzioni, variabili globali), associandoli al loro indirizzo o offset e dimensione. Fornisce al linker tutti i metadati cruciali per identificare, collegare o rilocare i blocchi di memoria. A livello ABI, un Simbolo è un'etichetta identificativa associata a uno specifico indirizzo di memoria (codice o dati) che deve essere visibile e manipolabile dal linker per risolvere incroci tra file oggetto o librerie. Non tutto ciò che si scrive in C diventa un simbolo ELF:
  - Funzioni (main inclusa): presenti,diventano simboli di tipo STT_FUNC, puntando all'indirizzo della loro prima istruzione in .text.
  - Variabili Globali e Statiche: presenti,diventano simboli di tipo STT_OBJECT, mappando lo spazio allocato in .data o .bss.
  - Costanti Globali (const int): presenti, sono simboli STT_OBJECT associati alla sezione .rodata.
  - Variabili Locali (Stack): assenti. Non esistono in .symtab. A livello hardware, una variabile locale è solo un'allocazione effimera di memoria gestita tramite aritmetica del frame pointer ([RBP - 0x10]). Conservano un nome testuale solo se si aggiungono esplicitamente le sezioni DWARF di debug (flag -g), ma restano invisibili al linker e assenti dalle tabelle ELF canoniche.
  - Macro (#define) e Immediati: Assenti. Scompaiono integralmente nel preprocessing (tradotti in valori letterali integrati negli opcode macchina).
  - Definizioni di struct: assenti. La definizione astratta di un tipo di dato (il suo template) serve solo al compilatore frontend per validare i cast e calcolare gli offset di memoria. Solo una istanza fisica globale di quella struct genererà una entry STT_OBJECT nella tabella, la cui dimensione equivarrà al sizeof dell'intera struttura.
La symbol table non memorizza i nomi per intero, ma punta semplicemente all'offset numerico dei caratteri all'interno della .strtab per ottimizzare lo spazio. Le specifiche ELF separano i metadati numerici dal testo per mantenere ogni singola struct Elf64_Sym rigorosamente a 24 byte: questo permette ai tool e al linker di iterare l'intera tabella a complessità O(1) sfruttando la pura aritmetica dei puntatori (symtab[i]), senza dover parsare o scavalcare stringhe di lunghezza variabile.

Struttura di una singola Entry in .symtab (Elf64_Sym),peso 24 bytes:
  - st_name: un intero a 4 byte che funge da offset. Punta all'indice numerico esatto all'interno della sezione .strtab in cui inizia la stringa zero-terminated del nome.
  - st_value: l'indirizzo virtuale (nell'eseguibile finale) o l'offset (nel file rilocabile) in cui è allocato il simbolo.
  - st_size: la dimensione fisica in byte (es. la quantità di byte dell'opcode per una funzione, o 4 byte per un dato uint32_t).
  - st_info: un singolo byte che, diviso tramite maschere bitwise, codifica sia il Tipo (Oggetto, Funzione, Sezione) sia il Binding (Globale, Locale, Weak). 
  I Tipi di Binding (STB - Symbol Binding): il binding definisce la "visibilità" e la priorità di un simbolo agli occhi del linker quando deve risolvere gli incroci tra decine di file oggetto (.o) diversi:
    - STB_LOCAL (Locale): simboli invisibili al di fuori del file oggetto in cui sono definiti. In C, corrispondono a tutto ciò che dichiaro con la keyword static (funzioni o variabili globali). Il linker non li userà mai per risolvere riferimenti esterni (extern) provenienti da altri file. Posso avere 100 file .c diversi che dichiarano una funzione locale static void init(), e il linker non genererà alcun conflitto.
    - STB_GLOBAL (Globale): simboli visibili a tutti i moduli del programma. In C, corrispondono alle normali dichiarazioni di funzioni e variabili globali. Risolvono attivamente le dipendenze esterne. Regola ferrea architetturale: se il linker trova in due file oggetto diversi due simboli STB_GLOBAL con lo stesso identico nome, il processo esplode con il fatale errore di multiple definition.
    - STB_WEAK (Debole): e' un simbolo globale "sacrificabile". In C si dichiara usando __attribute__((weak)). Se il linker si ritrova a dover unire due file in cui esiste un simbolo WEAK e un simbolo GLOBAL con lo stesso nome, non genera alcun errore: scarta silenziosamente la definizione debole e collega tutto a quella globale. Se trova solo quella debole, usa quella. È una tecnica usatissima dalle librerie (come la libc) per fornire un'implementazione di default di una funzione, garantendo allo sviluppatore la libertà di riscriverla (sovrascriverla) nel proprio codice senza mandare in crash la compilazione.
  - st_other: specifica la visibilità (es. Default, Hidden per impedire l'esportazione nelle librerie dinamiche).
  - st_shndx: l'indice della Section Header a cui appartiene il simbolo (es. punta alla riga della tabella che definisce .text se è una funzione).

- .strtab(String Table): una tabella,o meglio una gigantesca matrice, di stringhe testuali in formato zero-terminated(cioe' separate dal byte nullo \0) che contiene i nomi reali dei simboli (es. "main", "printf").
- .shstrtab(Section Header String Table): contiene solo e unicamente i nomi testuali delle sezioni stesse (es. .text, .data, .bss, .symtab, .shstrtab). Se guardo una riga della Section Header Table (Elf64_Shdr), c'e' un campo chiamato sh_name. Quel campo è banalmente un intero (un offset in byte). Quando readelf -S legge quel numero, va nella sezione .shstrtab, conta quel numero di byte e legge la stringa corrispondente (es. .text).

Nei binari di produzione symtab e strtab sono spesso rimosse (stripped) per offuscare i nomi delle funzioni e ridurre le dimensioni.
Ecco un esempio di codice C chirurgico per dissezionare esattamente come ogni elemento viene mappato nella .symtab dell'eseguibile.

        C
        // 1. Variabile globale standard
        int var_globale = 10; 

        // 2. Variabile globale statica
        static int var_globale_statica = 20; 

        // 3. Funzione statica
        static void mia_funzione() {
            // 4. Variabile locale standard
            int loc_normale = 1;
            
            // 5. Variabile locale statica
            static int loc_statica = 2;
        }

        // 6. Funzione standard
        int main() {
            // 7. Variabile locale del main
            int loc_main = 3;
            
            mia_funzione();
            return 0;
        }
Ecco l'esatta autopsia della .symtab generata dall'assembler e dal linker per questo codice:

  1) var_globale
  Binding ELF: STB_GLOBAL
  Tipo e Sezione: STT_OBJECT, allocata in .data.
  Motivo: Essendo dichiarata fuori da tutto senza static, è visibile all'intero programma. Il linker la registra come globale affinché altri file .o possano collegarsi ad essa usando extern int var_globale;.
  2) var_globale_statica
  Binding ELF: STB_LOCAL
  Tipo e Sezione: STT_OBJECT, allocata in .data.
  Motivo: È scritta a livello globale (file-scope), ma l'uso di static in questo contesto agisce sul linkage. Dice al compilatore: "Nascondi questo simbolo al di fuori di questo specifico file .c". Il linker la inserisce in .symtab come STB_LOCAL. Se un altro file tenta di fare un extern su di essa, il linker darà errore di undefined reference.
  3) mia_funzione
  Binding ELF: STB_LOCAL
  Tipo e Sezione: STT_FUNC, allocata in .text.
  Motivo: Esattamente come la variabile precedente. static su una funzione ne confina la visibilità al solo file sorgente in cui è scritta. Il linker le assegna STB_LOCAL impedendo ad altri file oggetto di invocarla.
  4) loc_normale
  Binding ELF: ASSENTE. Non esiste nella tabella dei simboli.
  Motivo: È una variabile automatica. A livello hardware non ha un indirizzo di memoria fisso; viene creata dinamicamente sullo Stack della CPU spingendo giù il registro RSP (sub rsp, 4) e manipolata tramite offset del frame pointer ([rbp - 4]). Poiché cessa di esistere quando la funzione termina, il linker non ha alcun motivo di conoscerla o tracciarla.
  5) loc_statica
  Binding ELF: STB_LOCAL
  Tipo e Sezione: STT_OBJECT, allocata in .data.
  Motivo: Qui static cambia significato. Non agisce sulla visibilità (che rimane confinata dentro le parentesi graffe della funzione per il compilatore C), ma altera la storage duration. Dice al compilatore: "Non metterla sullo Stack effimero, ma salvala in RAM permanente". Fisicamente viene stoccata in .data (accanto a var_globale). Affinché il codice possa trovarla a runtime, il compilatore deve per forza generare un simbolo ELF. Lo marca come STB_LOCAL (spesso storpiandone il nome in .strtab, es. loc_statica.1234) in modo che nessun'altra parte del programma all'infuori di quella funzione possa accedervi.
  6) main
  Binding ELF: STB_GLOBAL
  Tipo e Sezione: STT_FUNC, allocata in .text.
  Motivo: È una funzione standard. Deve essere STB_GLOBAL perché deve essere rintracciabile dal file oggetto di startup del sistema C (crt1.o), il quale contiene l'entry point logico _start che esegue la chiamata al tuo main.
  7) loc_main
  Binding ELF: ASSENTE.
  Motivo: Identico a loc_normale. È spazzatura temporanea sullo Stack, invisibile all'architettura ELF.
Questa chiarificazione coglie la differenza che esiste in C riguardo ai due tipi di utilizzo della keyword 'static':
- a livello globale (File-Scope): restringe il linkage (la visibilità logica) del simbolo al solo Translation Unit (il file .c che sto compilando). Marca l'ELF come STB_LOCAL nella .symtab.Il linker lo "vede", ma sa che non deve usarlo per risolvere eventuali riferimenti esterni (extern) provenienti da altri file .o.
- a livello locale (Function-Scope): modifica la storage duration (il ciclo di vita della memoria) della variabile. Invece di essere distrutta alla fine della funzione (come succede alle normali variabili allocate sullo Stack), sopravvive per tutta la durata del programma. Il valore di inizializzazione viene assegnato una sola volta (a compile-time o al primissimo avvio del programma), e le chiamate successive alla funzione modificheranno o leggeranno sempre la stessa cella di memoria, ignorando l'inizializzazione originaria. Rimuove la variabile dallo Stack effimero (invisibile ai metadati) e la promuove fisicamente in .data (se inizializzata a un valore non zero) o in .bss (se non inizializzata o inizializzata a zero). Per farla trovare al programma, il compilatore le crea un simbolo STB_LOCAL nella .symtab, spesso alterandone il nome interno (name mangling) per evitare conflitti con altre eventuali variabili static locali chiamate allo stesso modo in altre funzioni.

A tal proposito,vale la pena ricordare che lo standard ISO C definisce esattamente quattro tipi di scope per gli identificatori. Lo scope è un costrutto puramente sintattico e astraente che esiste solo nel frontend del compilatore (fase di parsing/AST) per risolvere lo shadowing dei nomi e i cicli di vita temporanei. Non appena il codice viene tradotto in Assembly, lo scope svanisce: rimangono solo offset calcolati rispetto a RBP/RSP (per le variabili di blocco) o veri e propri simboli ELF pronti per il linker (per entità a file scope o statiche). Inoltre, c'è un errore concettuale diffuso: quella che la maggior parte dei programmatori chiama "function scope" in riferimento alle variabili locali, in realtà è il block scope. Eccoli:
1) Block scope (Scope di blocco): si applica a qualsiasi identificatore dichiarato all'interno di una coppia di parentesi graffe { } o nella lista parametri della definizione di una funzione. La visibilità termina alla graffa di chiusura. Le normali variabili locali di una funzione possiedono un block scope, non un function scope.
2) File scope (Scope di file): si applica agli identificatori dichiarati al di fuori di qualsiasi blocco o lista di parametri (variabili globali e dichiarazioni di funzioni). La visibilità va dal punto di dichiarazione fino alla fine del file sorgente (EOF).
3) Function scope (Scope di funzione): in C, questo scope è riservato esclusivamente alle label del goto. Una label è l'unico identificatore visibile in qualsiasi punto all'interno dell'intera funzione in cui è definita, indipendentemente dal livello di annidamento dei blocchi. Nessuna variabile locale possiede un function scope. Le etichette (label) per il goto (es. cleanup_memory:) sono in sostanza le uniche entità in tutto il linguaggio C a ignorare completamente le parentesi graffe. Se mi trovo all'interno di tre cicli for annidati e si verifica un errore critico, potrei voler saltare a una routine di pulizia posta alla fine della funzione. L'istruzione goto cleanup_memory; esegue un salto in avanti (forward jump) verso un'etichetta che si trova fuori dal blocco corrente e che non è stata ancora dichiarata nel flusso di lettura sequenziale. Se le label del goto avessero un normale Block Scope, non potrei saltare liberamente dentro o fuori dai blocchi annidati. Per permettere la traduzione in salti assembly incondizionati (jmp), il compilatore C innalza le etichette al Function Scope: il nome della label diventa univoco e visibile in qualsiasi riga, blocco o annidamento all'interno della funzione in cui è definita, dal prologo all'epilogo. La pessima fama del goto deriva dalle crociate di Dijkstra degli anni '60 per prevenire lo spaghetti code. Tuttavia, nel C moderno di sistema (e il kernel Linux ne è letteralmente tappezzato), il goto è la best practice architettonica per l'error handling e il cleanup delle risorse, noto come pattern "Single Exit Point". Invece di annidare dieci if o duplicare le chiamate a free() in ogni ramo d'errore, esegui un goto cleanup_memory; verso il fondo della funzione, deallochi tutto in ordine inverso e ritorni pulito. È la simulazione più efficiente dei blocchi try/catch/finally e produce un control-flow graph molto più snello per il compilatore.
4) Function prototype scope: si applica ai nomi dei parametri usati esclusivamente nella dichiarazione di un prototipo di funzione (non nella sua implementazione). La visibilità termina alla parentesi tonda di chiusura.Quando scrivo in un header file:    void elabora_dati(int larghezza, int altezza);
I nomi larghezza e altezza non allocano memoria e non esistono al di fuori di quelle due parentesi. Nascono alla parentesi tonda di apertura e vengono distrutti dal parser alla parentesi di chiusura. Fino allo standard C89, questo scope era del tutto inutile, tanto che la prassi era omettere i nomi: void elabora_dati(int, int);. Dal C99 in poi, con l'introduzione dei VLA (Variable Length Arrays) passati come argomenti, il Function Prototype Scope è diventato un vincolo matematico per il parser. Prendiamo un prototipo del tipo :

void trasforma_matrice(int righe, int colonne, int matrice[righe][colonne]);
In questo caso, omettere i nomi è impossibile. Il compilatore frontend deve memorizzare i nomi righe e colonne all'interno di questo minuscolo scope temporaneo per poter valutare la geometria dell'array matrice. Non appena incontra la parentesi ), quei nomi svaniscono nel nulla, garantendo che non vadano mai in conflitto con eventuali macro o variabili globali omonime presenti nel resto del file sorgente. È utile per sintassi come i VLA (Variable Length Arrays) passati come parametri, es: void calc(int len, int array[len]);.
Introdotti nel C99, i VLA permettono di dimensionare un array a runtime (es. int array[n];),cioe' commettono l'eresia di allocare la memoria sullo Stack invece che sull'Heap,manipolando dinamicamente lo Stack spostando in basso il registro RSP in tempo di esecuzione. A differenza dei classici array statici(int array[100]) dove la dimensione e' nota a compile time,per cui il compilatore sa esattamente quanti byte allocare sulla stack,il cui frame viene quindi preparato in modo deterministico e sicuro(nel prologo della funzione, genera un'istruzione assembly con un numero hardcodato e immutabile: sub rsp, 100), il VLA e' uno strano ibrido tra gli array statici e quelli dinamici in cui,a livello assembly, il compilatore non può più hardcodare la dimensione del frame. Deve generare un codice che prende il valore della variabile n, lo moltiplica per 4, e lo sottrae dinamicamente al registro RSP in tempo di esecuzione (sub rsp, rax). Gli VLA sono universalmente condannati per la totale assenza di error handling: se provo a dichiarare  un array statico enorme come int array[999999999], il compilatore se ne accorge durante la compilazione e mi blocca o avvisa; se malloc fallisce mi restituisce NULL e posso gestire l'errore; se invece la n di un VLA è troppo grande (magari sporcata da un input utente,dalla lettura di un file corrotto o un input malevolo),il registro RSP (il puntatore allo stack) verrà sparato istantaneamente a decine di megabyte di distanza, sfondando la "Guard Page" del kernel e il limite rigido dello Stack (spesso 8MB, stack smash) e atterrando in una zona di memoria non mappata o riservata ad altre librerie, causando un Segmentation Fault o aprendo le porte a exploit di tipo Stack Clash usati per la privilege escalation. Il disastro è stato tale che il C11 li ha declassati a feature opzionale e Linus Torvalds li ha bannati per sempre dai sorgenti del kernel.


* Infine **i dati grezzi** sono i byte binari puri (gli opcode delle istruzioni macchina o i valori binari grezzi delle variabili/costanti, che confluiscono nelle sezioni .text per il codice, .data per le variabili, .rodata per le costanti, ecc.) memorizzati nel file, privi di sovrastrutture di metadati, ma semplicemente puntati dagli offset delle tabelle.


## GCC VS CC VS CLANG

- gcc (GNU Compiler Collection): e' lo storico compilatore di riferimento del mondo GNU/Linux. Supporta molteplici linguaggi (C, C++, Fortran) e utilizza un backend basato su rappresentazioni intermedie (RTL e GIMPLE).
- clang: e' il frontend nativo per l'infrastruttura di compilazione LLVM, scritto in C++, celebre per la modularità, la pulizia dei messaggi d'errore e la velocità di elaborazione.
- cc (C Compiler): e' tradizionalmente un symlink o un wrapper POSIX standard che punta al compilatore di sistema predefinito (storicamente gcc, mentre nei sistemi moderni o su macOS viene spesso rimappato direttamente su clang).
- GNU Binutils: un pacchetto software fondamentale di utility di basso livello per la manipolazione di binari e file oggetto. Include strumenti chiave come as (l'assembler), ld (il linker), objdump (disassemblatore), readelf (analizzatore di strutture ELF), nm (analizzatore di simboli), strip (rimozione dei metadati di debug) e ar (gestore di archivi statici .a). ld appartiene ufficialmente alle GNU Binutils : GCC non include il codice sorgente di ld al suo interno, ma lo invoca esternamente come fase finale (il "linking driver") per produrre l'eseguibile.


## PIPELINE DI GENERAZIONE DI UN ESEGUIBILE ELF: DA C AL BINARIO

La trasformazione di un sorgente in un ELF pronto per l'esecuzione avviene tramite la toolchain standard (es. GCC/Clang + GNU Binutils) che si occupa di tutte le fasi della pipeline di generazione richiamando internamente i singoli moduli (preprocessor, parser LLVM/GCC, assembler e linker).

1) Compilazione (Frontend & Backend): il codice C viene parsato (AST), ottimizzato tramite rappresentazioni intermedie (GIMPLE, RTL) e tradotto in assembly x86-64 puro. Possiamo identificare almeno 3 fasi differenti:
- Preprocessing (cpp): risoluzione delle macro (#define),inclusione degli header (#include),rimozione dei commenti. L'output e' ancora codice C, ma preprocessato(file con estensione .i).
- Compilazione (cc1, Frontend): analisi lessicale, sintattica e semantica del codice C, traduzione in un Abstract Syntax Tree (AST) e generazione della rappresentazione intermedia (IR),come Gimple e RTL. Gimple e' un'IR ad alto livello basata su alberi semplificati e codice a tre indirizzi (3-address code), usata per applicare ottimizzazioni indipendenti dalla CPU (es. loop unrolling, rimozione del codice morto). RTL (Register Transfer Language) e' un'IR a basso livello simile a un assembly virtuale con un numero infinito di registri virtuali, usata dal backend per tradurre il codice nell'architettura hardware specifica (es. x86-64).
Entrambe sono strutture dati in memoria scritte interamente in C (il linguaggio con cui è implementato il sorgente di GCC).
- Ottimizzazione e generazione del codice (cc1, Backend): elaborazione delle ottimizzazioni indipendenti e dipendenti dalla CPU e traduzione finale in codice Assembly specifico per l'architettura target(file con estensione .s).

2) Assemblaggio (as): l'assembler traduce le mnemoniche Assembly in opcode binari. L'output è un file oggetto rilocabile (.o in Linux), un ELF di tipo ET_REL. Un ET_REL generato dall'assembler contiene già tutte le mnemoniche tradotte in opcode macchina per le istruzioni locali del file sorgente, ma non possiede gli indirizzi di memoria definitivi per qualsiasi riferimento esterno (variabili globali esterne, funzioni importate tramite extern, o chiamate a librerie). Per questi simboli, l'assembler inserisce placeholder azzerati come offset 0x0 e compila una tabella di rilocazione (.rel.text o .rela.text) che istruisce il linker su come calcolare e patchare quegli indirizzi in futuro. Un file ET_REL è costituito interamente da sezioni separate (es. .text, .data, .bss, .rodata, .rela.text). Il linker esiste proprio per prendere queste sezioni separate da più file .o e fonderle insieme.
L'ET_REL inizia fisicamente con l'ELF Header (Elf64_Ehdr) impostato con e_type = ET_REL, seguito immediatamente dai dati grezzi delle sezioni (codice macchina, dati) e si conclude con la Section Header Table (fondamentale per i file oggetto, poiché il linker lavora esclusivamente con la vista a sezioni). Non possiede una Program Header Table (PHDR), poiché i file oggetto non vengono mai caricati direttamente in memoria dal kernel.

3) Linking Statico (collect2 / ld): gcc invoca un wrapper chiamato collect2, il quale a sua volta chiama il linker ld. Quest'ultimo prende in pasto multipli ET_REL .o (e archivi .a). Unisce le sezioni omologhe (tutte le .text insieme, tutte le .data insieme), risolve i simboli incrociati e gli indirizzi e applica le formule matematiche definite nelle rilocazioni per assegnare gli indirizzi di memoria virtuale definitivi.

4) Generazione dell'eseguibile: il risultato è un ELF di tipo ET_EXEC (eseguibile ad indirizzo base fisso, deprecato per ragioni di sicurezza) o ET_DYN (Position Independent Executable - PIE, lo standard moderno). In un ET_DYN, gli indirizzi generati dal linker non sono assoluti, ma relativi al registro RIP, permettendo al kernel di caricare il binario in un punto casuale della RAM (ASLR - Address Space Layout Randomization).

Cosa accade in caso di compilazione temporanea di piu' sorgenti .c? ogni volta che un compilatore traduce un file sorgente con l'opzione -c, l'assembler produce esattamente un file oggetto rilocabile (.o / ET_REL). Ciascun file .o possiede le proprie sezioni .text, .data, ecc. Il linker (ld) prende tutte le sezioni omologhe di tutti i file oggetto e le fonde insieme in macro-sezioni uniche nell'eseguibile finale (tutte le .text di tutti i file .o vengono concatenate in un'unica grande .text continua). Questa macro-sezione viene poi inserita nel rispettivo segmento PT_LOAD.


## COSA ACCADE QUANDO ESEGUO UN ESEGUIBILE BINARIO

La shell esegue un fork() e poi chiama execve sull'eseguibile("./a.out", ...). Il kernel apre il file, legge i primi byte e identifica il magic number \x7fELF. L'esecuzione passa all'handler load_elf_binary() all'interno del kernel source (fs/binfmt_elf.c). fs/binfmt_elf.c è il file sorgente del kernel Linux che implementa il gestore del formato ELF e che contiene la funzione cardine load_elf_binary(). Quando lancio un eseguibile, il kernel invoca questa funzione di bootstrap e parsing per leggere l'header ELF, allocare le strutture di task (mm_struct), mappare i segmenti PT_LOAD tramite la system call interna di mmap, configurare lo stack iniziale del processo e preparare il salto all'entry point.
Il kernel itera l'array dei Program Headers(mapping): per ogni PT_LOAD trovato, invoca un mmap() per copiare/associare quel blocco del file fisico nelle pagine di RAM del nuovo processo(Segmentazione), applicando i bit di protezione MMU specificati in p_flags (RX per il codice, RW per i dati).
La MMU (Memory Management Unit) e' l'unità hardware della CPU che traduce gli indirizzi virtuali in indirizzi fisici tramite le tabelle delle pagine (Page Tables) e applica i bit di protezione della memoria (RWX).
La AGU (Address Generation Unit) e' invece l' unità hardware dedicata esclusivamente al calcolo degli indirizzi di memoria complessi per le istruzioni di load/store (es. basati su registri base, indice e scala: [rax + rbx*4 + 0x123]), sgravando le ALU principali.

Quale e' la differenza tra un **binario statico** e un **binario dinamico**? Il binario statico non contiene segmenti PT_INTERP. Il kernel imposta il registro RSP (lo stack con argv ed envp) e salta direttamente all'indirizzo e_entry letto dall'ELF Header. In caso di binario dinamico(SOTA per Linux) esiste un segmento PT_INTERP che punta a ld-linux.so. ld-linux.so non fa parte del sorgente del kernel, ma e' un eseguibile condiviso (userspace) che risiede sul filesystem (es. in /lib64/ld-linux-x86-64.so.2). so sta per Shared Object(Oggetto condiviso).Il kernel mappa in memoria non solo il mio eseguibile, ma anche l'interprete (il linker dinamico). Invece di saltare all'e_entry del mio file, il kernel salta all'e_entry del linker dinamico.
C è un linguaggio compilato in codice macchina nativo e non ha bisogno di un interprete nel senso di una macchina virtuale (come Python o Java). Tuttavia, i moderni eseguibili Linux sono quasi sempre dinamici, ovvero dipendono da librerie condivise esterne (come la libc.so.6). Le librerie condivise sono file binari contenenti funzioni precompilate (come la libc) che non vengono incorporate staticamente nel codice dell'eseguibile, ma vengono mappate una sola volta in memoria RAM e condivise contemporaneamente tra tutti i processi in esecuzione che ne hanno bisogno. Per consentire a un eseguibile di risolvere tali dipendenze a runtime, il file ELF incorpora un puntatore a un componente esterno: il **linker dinamico** (/lib64/ld-linux-x86-64.so.2). Nelle specifiche ELF, questo componente viene formalmente denominato Interprete (PT_INTERP). Di conseguenza, quando eseguo un binario dinamico, il kernel mappa in memoria sia l'eseguibile sia il linker dinamico, passando inizialmente il controllo a quest'ultimo affinché risolva i simboli e prepari l'ambiente, prima di cedere definitivamente l'esecuzione al punto d'ingresso del mio programma.
Il linker dinamico(ld.so) si attiva a runtime, analizza il segmento PT_DYNAMIC dell' eseguibile, mappa in memoria tutte le librerie condivise necessarie (es. libc.so.6), risolve i simboli essenziali, popola la GOT (Global Offset Table) e la PLT (Procedure Linkage Table) per consentire le chiamate a funzioni esterne, e infine cede il controllo saltando all' e_entry (che solitamente punta a _start, la quale inizializza la libc e infine chiama main()). **GOT (Global Offset Table)** e' una tabella di puntatori situata nel segmento dati (RW) che contiene gli indirizzi di memoria effettivi delle funzioni esterne e delle variabili globali, risolti a runtime dal linker dinamico. **PLT (Procedure Linkage Table)** e' invece una tabella di stub di codice eseguibile (RX) che permette al codice di saltare verso funzioni esterne (es. printf). Poiché con i binari PIE e l'ASLR gli indirizzi cambiano a ogni avvio, la PLT funge da tramite: interroga la GOT; se la funzione non è ancora stata risolta, attiva il linker dinamico (ld.so) per risolverla al primo giro (lazy binding), memorizzando poi l'indirizzo nella GOT per tutte le chiamate successive.
GOT e PLT sono strutturalmente parte dell'eseguibile, che contiene sezioni dedicate (.plt e .got / .got.plt) generate dal linker dinamico. Esistono come dati sul disco (nei segmenti PT_LOAD) e vengono caricati direttamente in RAM dal kernel al momento dell'esecuzione. Ogni processo ha il suo spazio di indirizzamento virtuale isolato, quindi possiede le sue istanze private di GOT e PLT in RAM (sebbene le pagine delle librerie condivise sottostanti siano mappate in condivisione fisica a livello di kernel).

Nei binari moderni Position Independent Executable (ET_DYN), gli indirizzi risolti dal linker non sono assoluti (fissi), ma relativi al registro RIP (Instruction Pointer). Quando si parla di **indirizzamento relativo al RIP**, si riferimento all'istruzione attualmente in esecuzione. Poiché il kernel carica il binario in un punto casuale della RAM (ASLR), il registro RIP punta dinamicamente a quell'indirizzo base effettivo; di conseguenza, il codice calcola gli offset interni sommando o sottraendo la distanza relativa rispetto alla posizione corrente del RIP, garantendo il funzionamento del programma indipendentemente dalla locazione fisica in memoria.
Il motivo per cui funziona è esattamente perché il RIP cambia in continuazione. L'indirizzamento RIP-relative non usa indirizzi assoluti (fissi), ma spostamenti relativi (offset) calcolati in base alla posizione corrente del processore.
ESEMPIO:
Se scrivo un'istruzione che deve leggere una variabile o saltare a una funzione vicina in un binario PIE il compilatore non genera un'istruzione con un indirizzo fisso del tipo mov rax, [0x401050], piuttosto una del tipo mov rax, [rip + 0x1234]. A runtime, la CPU esegue l'istruzione: prende il valore attuale del registro RIP (che punta all'istruzione successiva) e ci somma l'offset costante 0x1234.
Poiché l'offset in byte tra l'istruzione e la variabile è matematicamente fisso (indipendentemente da dove il kernel decide di caricare il programma in RAM grazie all'ASLR), la somma RIP + offset punterà sempre esattamente al bersaglio corretto. Il RIP cambia ad ogni ciclo di clock, ma la distanza relativa tra le parti del codice rimane immutata.

Linker statico e dinamico sono dunque due software completamente distinti che operano in momenti temporali e contesti operativi opposti: 
- **il linker Statico** (ld / GNU Binutils) e' un tool di sviluppo che gira sulla macchina di compilazione (offline). Prende i file oggetto .o generati dall'assembler, risolve i simboli interni, calcola le rilocazioni e assembla il file ELF finale sul disco. Una volta terminata la compilazione, il compito di ld è esaurito e il binario e' pronto.
- il linker Dinamico (ld-linux-x86-64.so.2 / ld.so) e' una libreria di sistema (un eseguibile condiviso) che risiede fisicamente sul sistema operativo target (es. in /lib64/). Entra in azione a runtime: nel momento esatto in cui eseguo un binario dinamico, il kernel Linux legge l'header PT_INTERP, scopre che il binario ha bisogno di ld.so, mappa in memoria sia il tuo programma sia il linker dinamico, e cede inizialmente il controllo a quest'ultimo. ld.so si occupa di aprire le librerie condivise (.so), caricarle in RAM, risolvere i simboli esterni mancanti (popolando la GOT) e solo allora avviare l'esecuzione del codice.

Che differenza c'e' allora tra **funzione extern** e **funzione condivisa (dynamic)**? extern è una keyword di dichiarazione logica a livello di linguaggio C e Assembly che dice al compilatore di non generare un indirizzo definitivo per quel simbolo, lasciando un segnaposto per il linker. La funzione condivisa è l'entità binaria reale che risiede all'interno di una libreria esterna (.so). Quando dichiaro una funzione extern e questa appartiene a una libreria esterna (es. printf della libc), il linker inserisce una voce nella PLT/GOT, demandando al linker dinamico (ld-linux.so) il compito di risolverla a runtime agganciando l'indirizzo reale.


## READELF E OBJDUMP

Readelf e objdump sono due analizzatori binari appartenenti alla suite GNU Binutils, ma differiscono radicalmente nel motore di parsing e nell'obiettivo d'uso. La differenza architetturale chiave risiede nella dipendenza dalla libreria BFD (Binary File Descriptor).

* Readelf è un parser nativo e indipendente. Non utilizza la libreria BFD, il che significa che legge unicamente le strutture dati grezze definite in <elf.h>. È lo strumento di elezione per l'analisi chirurgica dei metadati (header, segmenti, sezioni, rilocazioni) perché mostra esattamente ciò che è scritto sul disco, senza astrazioni o correzioni silenziose. Supporta esclusivamente file in formato ELF.
* Objdump è un'interfaccia costruita sopra la libreria BFD. Poiché BFD funge da strato di astrazione universale, objdump è in grado di leggere molteplici formati binari (ELF, PE/COFF per Windows, Mach-O per macOS, a.out, b.out). Il suo scopo primario non è l'analisi dei metadati ELF (dove risulta meno preciso di readelf a causa del layer BFD), ma il disassemblaggio del codice macchina in istruzioni leggibili e l'ispezione mista (sorgente/assembly).

# Tipi di File Analizzabili

Entrambi i tool operano sulla stessa famiglia di artefatti generati dalla toolchain C/C++, ma con focus differenti:

- File oggetto rilocabili (.o / ET_REL): per ispezionare sezioni .text non ancora linkate e tabelle di rilocazione .rela .
- Eseguibili (ET_EXEC e ET_DYN/PIE): i binari finali generati dal linker.
- Librerie condivise (.so / ET_DYN): per mappare i simboli esportati e la PLT/GOT.
- Archivi statici (.a): archivi ar contenenti multipli file .o.
- Core dumps (ET_CORE): generati dal kernel al crash del processo, analizzati principalmente con readelf per mappare lo stato dei registri e i segmenti di memoria (PT_NOTE) salvati al momento del segfault.

# Analisi delle flag di readelf

Le flag di readelf sono progettate per dissezionare le tabelle logiche e fisiche dell'eseguibile. L'aggiunta della flag -W (--wide) è sempre mandatoria nei sistemi a 64-bit per impedire che il terminale tronchi gli indirizzi a 8 byte mandando a capo l'output.

### Ispezione degli Header principali

* -h (--file-header): stampa l'ELF Header (Elf64_Ehdr). Rivela il magic number, l'endianness, l'entry point (e_entry) e l'offset delle due tabelle principali (Program e Section Header).
* -l (--program-headers o --segments): stampa la Program Header Table (Elf64_Phdr). Fondamentale per vedere la Execution View usata dal kernel, il mapping dei segmenti PT_LOAD, i loro permessi (R, W, E) e l'allineamento.
* -S (--section-headers o --sections): stampa la Section Header Table (Elf64_Shdr). Mostra la Linking View, l'indirizzo base, l'offset fisico e i flag (alloc, execute, write) di sezioni come .text, .data, .bss.
* -e (--headers): combina -h, -l e -S in un unico output.

### Analisi dei Simboli e Rilocazioni

* -s (--syms o --symbols): esegue il dump della tabella dei simboli statica (.symtab). Mostra funzioni e variabili, la loro dimensione e a quale sezione appartengono (o UND se esterne).
* --dyn-syms: mostra esclusivamente i simboli dinamici (.dynsym), ovvero quelli necessari al linker dinamico a runtime.
* -r (--relocs): stampa le tabelle di rilocazione (es. .rela.text in un .o, o le rilocazioni PLT/GOT in un eseguibile dinamico). Indica gli offset da patchare e le formule matematiche associate.
* -d (--dynamic): mostra il contenuto del segmento PT_DYNAMIC. Indica le librerie condivise richieste (NEEDED, es. libc.so.6) e l'array di inizializzazione.

### Estrazione dei dati grezzi (Payload & Debug)

* -x <numero_o_nome_sezione> (--hex-dump): stampa un dump esadecimale e ASCII del contenuto puro di una sezione (es. readelf -x .rodata a.out).
* -p <numero_o_nome_sezione> (--string-dump): stampa il contenuto di una sezione interpretando i byte come stringhe terminate da null (zero-terminated). Usato su .strtab o .shstrtab.
* -n (--notes): decodifica i segmenti o le sezioni di tipo NOTE. Fondamentale nell'analisi dei core dump o per leggere l'ABI-tag.


## Analisi delle flag di objdump

Le flag di objdump sono orientate al reverse engineering del codice eseguibile e all'analisi dell'opcode.

### Controllo del Disassemblatore

* -d (--disassemble): smonta solo le sezioni che si suppone contengano codice eseguibile (tipicamente .text, .init, .plt). Converte l'opcode binario in assembly.
* -D (--disassemble-all): forza il disassemblaggio di tutte le sezioni, indipendentemente dai flag della sezione. Fondamentale nell'analisi di malware o packer, dove istruzioni valide potrebbero essere nascoste in sezioni non eseguibili (es. .data).
* -M <flavor> (--disassembler-options): modifica la sintassi. In x86-64, il default è att (AT&T, opcode sorgente, destinazione, prefissi % e $). Usare -M intel converte l'output in sintassi Intel (opcode destinazione, sorgente, memoria tra parentesi quadre).
* -S (--source): intercala il codice sorgente (es. in C) al codice assembly smontato. Richiede che il binario sia stato compilato con i simboli di debug (flag -g in GCC/Clang).

### Estrazione Dati e Header (BFD-based)

* -f (--file-headers): mostra le informazioni generali dell'header in formato agnostico BFD (non ELF puro). Riporta l'architettura target e i flag di stato del file (es. HAS_SYMS, D_PAGED).
* -h (--section-headers): stampa la tabella delle sezioni. È l'equivalente BFD di readelf -S, ma formattato diversamente e limitato da ciò che la libreria BFD considera una "sezione".
* -s (--full-contents): genera un hexdump affiancato ad ASCII di tutte le sezioni che contengono dati fisici sul disco (ignora .bss). Simile a readelf -x, ma su tutto il file.
* -j <nome_sezione> (--section): filtra l'output di -d o -s per operare esclusivamente su una sezione target (es. objdump -d -j .text -M intel a.out).

### Simboli e Rilocazioni a Runtime

* -r (--reloc): stampa le rilocazioni inline al disassemblaggio. Utilissimo sui file oggetto (.o) per capire quale simbolo esterno sta rimpiazzando i placeholder 0x0 nel codice assembly.
* -R (--dynamic-reloc): mostra esclusivamente le rilocazioni dinamiche usate dal linker a runtime (la tabella delle entries della GOT che verranno popolate da ld.so).
* -t (--syms): stampa la tabella dei simboli in formato BFD, indicando flags logici che specificano se il simbolo è globale (g), locale (l), una funzione (F) o un dato (O).
* -T (--dynamic-syms): equivalente a -t, ma per i simboli esportati dinamicamente.

## PERCHE' UN MAIN ANCHE BANALE GENERA DECINE DI SEZIONI E SEGMENTI DIVERSI?

Quando compilo anche il programma più banale, GCC/Clang avvolgono il main() all'interno di un'enorme infrastruttura di sistema precompilata: il C Runtime (CRT), il framework per il linking dinamico e le moderne mitigazioni di sicurezza del kernel Linux. Un main con un banale include della libreria stdio.h e un write di una stringa arriva a contenere fino a 31 sezioni nella linking view e 13 segmenti nella execution view.
Le 31 sezioni derivano dal fatto che il linker fonde il file oggetto con una serie di librerie standard e moduli di avvio:
- il Boilerplate del C Runtime (CRT): GCC compila il main, ma l'entry point reale punta a _start. Per gestire questo, il linker ha importato staticamente nel binario i file oggetto di sistema crt1.o, crti.o e crtn.o. Questi file aggiungono codice boilerplate e iniettano sezioni come .init, .fini, .init_array e .fini_array, che servono a eseguire i costruttori globali prima che il mio main parta, e i distruttori quando faccio un return o chiami exit().
- l'infrastruttura dinamica (PIE): dal momento che il binario è compilato come ET_DYN (PIE) e utilizza una libreria condivisa (write è in realtà un wrapper in C importato dalla libc.so.6), il compilatore deve costruire tutte le tabelle per permettere al linker dinamico (ld.so) di risolvere quell'indirizzo in RAM. Questo genera un mare di sezioni: .interp, .dynamic, .dynsym (simboli dinamici), .dynstr (stringhe dinamiche), le hash table per velocizzare la ricerca (.hash / .gnu.hash), le rilocazioni (.rela.dyn, .rela.plt) e ovviamente .plt (Procedure Linkage Table) e .got / .got.plt (Global Offset Table).
- unwinding dello stack: anche in C puro, i moderni compilatori includono le tabelle DWARF per il frame-unwinding, necessarie per funzioni come backtrace(), per il debugging o per la cancellazione dei thread POSIX. Questo crea le sezioni .eh_frame e .eh_frame_hdr.
- note e metadati: il linker inserisce firme digitali o hash per debuggare il binario. Genera .note.gnu.build-id (l'hash univoco della compilazione) e .note.ABI-tag (la versione minima del kernel Linux supportata).
- gestione stringhe e costanti: .rodata per le costanti (come "stringa"), .shstrtab (i nomi testuali delle sezioni stesse) e .strtab.

In passato, un binario Linux aveva essenzialmente due o tre segmenti PT_LOAD (uno per il codice RX, uno per i dati RW). Oggi, le policy di sicurezza richiedono una separazione iper-granulare dei permessi di pagina (W^X rigoroso), spingendo il linker a segmentare la memoria in modo quasi ossessivo.

* 1. I **4 Segmenti PT_LOAD moderni**: per impedire esecuzioni di codice malevolo, la memoria viene divisa in 4 blocchi fisici distinti, ciascuno con permessi MMU restrittivi:

- PT_LOAD **R--**(Offset 0x0): contiene l'ELF header iniziale, i Program Headers non eseguibili(corrispondenti alle sezioni .interp, .note.*, .gnu.hash, .dynsym, .dynstr, .gnu.version*, .rela.dyn, .rela.plt) e le note. In sostanza tutto cio' che il kernel e il linker dinamico devono leggere prima di avviare il programma. Non contiene istruzioni eseguibili.
- PT_LOAD **R-X**(Offset 0x1000): contiene esplicitamente solo il codice eseguibile (.init, .text, .plt, .plt.got, .plt.sec, .fini). Qui sta l'OEP (e_entry), dentro .text al simbolo _start. È l'unico segmento eseguibile: isola il codice sia dai dati sia dalle tabelle.
- PT_LOAD **R--**(Offset 0x2000): contiene i dati a sola lettura post-rilocazione (costanti, .rodata, .eh_frame).Stringhe letterali ("ciao\n"), variabili const globali, jump table degli switch e tabelle DWARF per lo stack unwinding. Separato dal 2° LOAD per impedire che costanti/tabelle vengano usate come gadget ROP eseguibili.
- PT_LOAD **RW-**: contiene i dati mutabili (.data, .bss, .init_array, .fini_array, .dynamic, le parti scrivibili della got). Variabili globali/statiche mutabili e puntatori risolti a runtime. La .bss sta sempre fisicamente in fondo a questo segmento perché p_memsz > p_filesz può espandersi in RAM solo alla coda dell'ultimo blocco mappato dal file.

Tutti gli altri segmenti della Program Header Table non allocano nuova memoria, ma sono finestre/puntatori che ritagliano sezioni specifiche già contenute dentro i 4 PT_LOAD sopra.

* 2. I **Segmenti di Protezione GNU**:

- PT_GNU_STACK: un segmento con permessi **RW-**. Non contiene dati fisici sul disco (filesz = 0) e non corrisponde ad alcuna sezione, ma e' un banale flag che serve a comunicare esplicitamente al kernel che lo stack del tuo processo non deve essere eseguibile (NX, prevenendo attacchi buffer overflow). Senza questo header, per retrocompatibilità, il kernel Linux lascerebbe lo stack eseguibile.
- PT_GNU_RELRO: (RELocation Read-Only). Indica a ld.so che, dopo aver risolto gli indirizzi a runtime (es. write), alcune pagine della GOT e di .dynamic devono essere immediatamente bloccate in modalità Read-Only per prevenire attacchi di GOT Overwrite. Mappa le sezioni .init_array, .fini_array, .dynamic, .got (sta nella prima metà del 4° LOAD RW): è un trucco chirurgico del linker. Poiché ld.so deve scrivere nella .got e in .dynamic solo durante l'avvio, il linker raggruppa queste sezioni all'inizio del 4° LOAD allineandole al confine di pagina (0x4000). Appena ld.so finisce le rilocazioni, invoca mprotect(..., PROT_READ) su questo sotto-intervallo rendendolo R-- (bloccando gli attacchi di GOT Overwrite), mentre .data e .bss subito dopo restano RW-.
- PT_GNU_PROPERTY: configura mitigazioni hardware moderne a livello di CPU, come l'Intel CET (Control-flow Enforcement Technology) o gli shadow stacks. Sta dentro il 1° PT_LOAD R.
- PT_GNU_EH_FRAME: un segmento dedicato unicamente a far trovare rapidamente la tabella .eh_frame_hdr al sistema per l'unwinding.

* 3. I **Segmenti Strutturali**:

- PT_PHDR: dice al kernel e al linker dinamico dove caricare la tabella stessa dei Program Headers in ram senza dover rileggere l'ELF Header. Sta dentro il 1° PT_LOAD R.
- PT_INTERP: dice al kernel,prima di avviare qualsiasi istruzione in user-space, quale programma caricare per risolvere le dipendenze dinamiche,quindi in genere passa la stringa null terminated /lib64/ld-linux-x86-64.so.2 al kernel. Viene in genere mappato nel primo PT_LOAD R.
- PT_DYNAMIC: fornisce al linker dinamico a runtime,subito dopo il caricamento in ram e prima di saltare all'OEP, un array di struct Elf64_Dyn, ognuna di 16 byte(essenzialmente una lista di coppie chiave-valore),ognuna sostanzialmente una tabella che dice al linker dinamico come risolvere le dipendenze(librerie .so richieste,simboli e rilocazioni). Viene in genere mappato nell'ultimo PT_LOAD RW,perche' il linker dinamico ld.so deve poter modificare alcun campi di PT_DYNAMIC direttamente in ram a runtime.Sta nel quarto PT_LOAD RW.
- 2 o più PT_NOTE: usati per mappare in RAM le note generate in fase di link (build-id, ABI-tag). Stanno dentro il 1° PT_LOAD R.

Se voglio vedere la differenza tra il mio codice e l'infrastruttura di sistema, posso riscrivere il file C invocando la syscall pura tramite inline assembly (syscall invece di chiamare write, per sbarazzarmi della libc) e compilando con il comando:
gcc -nostdlib -static file.c

Nostdlib dice a GCC (e di riflesso al linker ld) di non linkare la libreria standard del C (libc) e non includere i file oggetto di startup del sistema (crt1.o, crti.o, crtn.o).

Questo escluderà il linking dinamico, il C runtime, la libc e tutti i boilerplate di GCC. Eseguendo di nuovo readelf -h, vedro' l'overhead crollare a pochissime sezioni e segmenti.
Quando scrivo di usare syscall,non intendo la funzione fornita da unistd.h,perche' e' anch' essa un costrutto della libc, ma l'istruzione hardware syscall sfruttando l'assembly inline di GCC, rispettando rigorosamente la System V ABI per x86-64.

Ecco un esempio di sorgente C definitivo, ridotto all'osso, in cui non abbiamo più a disposizione printf, malloc, strlen, né alcun wrapper. Poiché elimino crt1.o, elimino anche la funzione di inizializzazione di sistema che va a chiamare il main(). Ecco perché nel codice ho dovuto chiamare direttamente _start: è il simbolo che il linker cerca di default come e_entry dell'header ELF.
Rimuovendo il C Runtime (CRT), spazzo via tutte le sezioni .init, .fini, .init_array, .eh_frame e i segmenti associati. Siamo in un ambiente freestanding puro:
```c
// Nessun #include. Non ci servono header della libc.
// Sostituiamo main() con _start, il vero entry point richiesto dal linker
void _start() {
    const char msg[] = "a\n";
    
    // 1. Syscall: sys_write (RAX = 1)
    __asm__ volatile (
        "syscall"
        : // Nessun output
        : "a" (1),          // RAX = 1 (sys_write)
          "D" (1),          // RDI = 1 (stdout)
          "S" (msg),        // RSI = puntatore al buffer
          "d" (2)           // RDX = lunghezza (2 byte)
        : "rcx", "r11", "memory" // Registri sporcati dall'istruzione syscall
    );

    // 2. Syscall: sys_exit (RAX = 60)
    // Se non chiamo sys_exit, la CPU continuerà a eseguire spazzatura oltre la fine
    // della funzione _start, causando un Segmentation Fault.
    __asm__ volatile (
        "syscall"
        : 
        : "a" (60),         // RAX = 60 (sys_exit)
          "D" (0)           // RDI = 0 (exit code)
        : "rcx", "r11", "memory"
    );
}
```
Static dice al linker di risolvere tutte le dipendenze al momento della compilazione e incorporare il codice macchina di tutto ciò che serve direttamente dentro il file binario.
In questo esempio specifico (dove non usiamo funzioni esterne), dice semplicemente di non preparare il terreno per le librerie dinamiche. Static elimina completamente il linker dinamico. Spariscono il segmento PT_INTERP (addio ld-linux.so), il segmento PT_DYNAMIC, la PLT (.plt), la GOT (.got) e tutte le tabelle dei simboli dinamici (.dynsym, .dynstr, .hash). L'eseguibile passa dal tipo ET_DYN (PIE) al tipo ET_EXEC (eseguibile assoluto base fisso).

Se compilo il codice soprastante con `gcc -nostdlib -static file.c` e poi lancio `readelf -l a.out`, i 13 segmenti originari saranno magicamente crollati a soli 2 o 3 segmenti PT_LOAD, e le 31 sezioni a malapena 4 o 5 (.text, .rodata, .symtab, .strtab, .shstrtab).


## SYSCALL MMAP
Contenuta nella libreria <sys/mman.h>, a livello kernel **mmap (Memory Mapped)** altera le page tables della CPU per mappare fisicamente le pagine di un file su disco all'interno dello spazio di indirizzamento virtuale del mio processo. 

```c
void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset);

```

### Argomenti

1. `addr`: l'indirizzo di memoria in cui mappare il file sul disco.
Passando NULL chiedo al kernel di trovare autonomamente un'area libera nella memoria virtuale. E' possibile anche forzare manualmente un indirizzo,ma il rischio e' quello di collisioni con la memoria allocata per altri processi.
2. `length` : la dimensione in bytes della memoria da mappare. 
3. `prot` (protezione hardware): setta i permessi della Memory Management Unit (MMU) per le pagine mappate.
4. `flags` (comportamento della memoria): decide chi vede le modifiche al file:
* MAP_SHARED: se scrivi nell'array in memoria, il kernel aggiorna fisicamente il file sul disco.
* MAP_PRIVATE: innesca il Copy-On-Write; le scritture avvengono solo in RAM e non modificano il file originale su disco.
5. `fd`:l'intero restituito dalla chiamata a open().
6. `offset`: da quale punto del file iniziare a mappare. Nel 99% dei casi, e sicuramente per parsare un ELF, si passa 0 (l'inizio esatto del file). L'offset deve essere sempre un multiplo della page size del sistema,tipicamente 4096 bytes.

La funzione inversa è **munmap(void *addr, size_t length)**. Distrugge la mappatura e rilascia le pagine al kernel. Operazione obbligatoria prima di chiudere il programma per un cleanup impeccabile.

### Il Valore di Ritorno

Se ha successo, mmap restituisce il puntatore generico void * all'inizio dell'area allocata in RAM.
In caso di fallimento, mmap NON restituisce NULL,ma imposta una macro specifica chiamata **MAP_FAILED** (che a livello macchina equivale a (void *)-1).
Se faccio error handling con if (ptr == NULL), il programma crasherà: c'e' bisogno rigorosamente di verificare if (ptr == MAP_FAILED).


## LSEEK
A livello di kernel Linux, lseek non esegue alcuna operazione fisica di I/O sul disco. Si limita ad aggiornare un singolo intero: la variabile f_pos (file position) all'interno della struct file che il Virtual File System (VFS) del kernel ha associato al tuo file descriptor.
La firma logica richiede tre argomenti e restituisce un valore.

### Gli Argomenti
1. `fd` (file descriptor): l'intero restituito dalla chiamata a open. Deve riferirsi a un file regolare. Se provo a usare lseek su una pipe, un socket o una FIFO, il kernel restituisce un errore specifico (ESPIPE - Illegal seek), perché i flussi di dati continui non hanno il concetto matematico di "posizione".
2. `offset` (lo spostamento): il numero di byte di cui voglio spostare il cursore. Può essere un numero positivo (spostamento in avanti), negativo (all'indietro) o zero (nessun offset rispetto al punto di riferimento). Il tipo di dato è off_t, che su architetture a 64 bit è un intero con segno a 64 bit (permette di gestire file di dimensioni nell'ordine degli exabyte).
3. `whence` (il punto di riferimento): e' la direttiva che dice al kernel da dove iniziare a contare l'offset. Le macro ammesse sono tre:
* `SEEK_SET`: l'offset è calcolato dall'inizio assoluto del file (byte 0).
* `SEEK_CUR`: l'offset è calcolato a partire dalla posizione attuale in cui si trova il cursore.
* `SEEK_END`: l'offset è calcolato a partire dall'esatta fine del file.

### Il Valore di Ritorno

Se l'operazione ha successo, lseek restituisce la nuova posizione del cursore in byte, misurata dall'inizio assoluto del file (offset 0), indipendentemente dalla macro whence usata.Ecco perché usarlo con SEEK_END e un offset di 0 calcola la dimensione del file: dico al kernel di spostare il cursore alla fine esatta del file, aggiungere zero byte, e ritornarmi la distanza dal byte zero. Il numero restituito è letteralmente la size del binario in byte.
Se l'operazione fallisce, restituisce (off_t) -1 e imposta la variabile globale errno,che,come sempre, va checkata rigorosamente.

C'è un comportamento di sistema di lseek che è vitale conoscere a basso livello. Cosa succede se uso SEEK_END e aggiungo un offset in avanti di un milione di byte (scavalcando la fine fisica del file) e poi chiamo write?
Il kernel Linux non ti dà errore ma estende virtualmente il file creando un cosiddetto buco (hole). In termini di file system, viene creato un file sparso (Sparse File). Se un altro programma proverà a leggere quel milione di byte vuoti, il kernel gli restituirà un flusso di byte a zero (\0), ma sul disco rigido quei megabyte non verranno mai allocati fisicamente finché non ci scrivero' dentro dati reali.


# XXD

Xxd è una utility Unix da riga di comando (distribuita insieme a vim) che legge un file o uno stream byte per byte e ne genera il dump esadecimale, oppure esegue l'operazione inversa (ricostruendo un binario da un dump hex tramite -r).Quando lo invoco con il flag -i (C include style) `xxd -i stub.bin > stub.h` legge i byte grezzi di stub.bin, converte ciascun byte nel corrispondente letterale esadecimale C (0x50, 0x57, ...) e genera direttamente un file sorgente C valido contenente due simboli:
- un array unsigned char stub_bin[] = { ... }; con l'intera sequenza di opcode.
- una variabile unsigned int stub_bin_len = N; con la lunghezza esatta del binario in byte.
In un solo comando nel Makefile trasformo stub.bin in un header C pronto per #include in una singola riga, senza dover scrivere pipeline di parsing testuale (sed/awk) e senza dover ricopiare a mano gli opcode ogni volta che modifico una singola istruzione in stub.s.
Includendo stub.h nella compilazione, i byte dello stub vengono incorporati direttamente nella sezione .data di woody_woodpacker. Il packer diventa un eseguibile unico e autonomo,senza alcuna dipendenza a runtime, che posso lanciare da qualsiasi directory senza dover cercare un file stub.bin esterno sul disco.

Possibili **alternative** all'uso di Xxd:
- utility POSIX (hexdump o od): presenti su qualsiasi distribuzione Linux minimalista anche in assenza del pacchetto vim/xxd. Estraendo i byte con hexdump -v -e '16/1 "0x%02x, " "\n"' stub.bin (o od -An -tx1 -v stub.bin) ottengo la lista esadecimale, a cui devo però aggiungere manualmente l'intestazione e la chiusura dell'array C.
- lettura a runtime in C (open + lseek + read): invece di generare stub.h, potevo lasciare stub.bin su disco e caricarlo in un buffer dal codice C usando le syscall già autorizzate per la mandatory. Elimina la necessità di tool di conversione, ma obbliga stub.bin a trovarsi sempre nel percorso atteso quando eseguo il packer.   
- copia manuale tramite objdump: assemblo temporaneamente con nasm -f elf64 stub.s -o stub.o e leggo gli opcode esadecimali con objdump -d -M intel stub.o, trascrivendoli a mano in un array C. Utile per ispezionare l'allineamento delle istruzioni durante il debug, ma soggetto a errori di trascrizione se lo stub cambia spesso.
- embedding diretto via linker o C23 (ld -r -b binary / #embed): ld permette di convertire un file binario grezzo in un file oggetto .o linkabile direttamente con gcc esponendo i simboli _binary_stub_bin_start e _binary_stub_bin_end, mentre lo standard C23 introduce la direttiva #embed "stub.bin" per includere byte grezzi in un array senza tool esterni.


# URANDOM

## Ontologia della Casualità: TRNG, PRNG e CSPRNG

Una CPU basata su architettura di **von Neumann**(dati e istruzioni condividono la stessa memoria fisica e lo stesso bus verso la cpu,che dunque non puo' eseguire un istruzione e leggere/scrivere un dato nello stesso ciclo di clock,Von Neumann Bottleneck) o **Harvard**(dati e istruzioni risiedono in due memorie fisicamente separate collegate da bus indipendenti,per cui la cpu puo' fare fetch dell'istruzione successiva contemporaneamente all'accesso ai dati in memoria) o **Harvard modificata**(come le cpu moderne,esternamente hanno un bus verso una Ram unificata per dati e istruzioni,ma internamente hanno cache di primo livello separate L1i e L1d per dati e istruzioni con bus distinti) è, per costruzione fisica e logica, una macchina a stati finiti deterministica: a parità di stato iniziale dei registri, della memoria e degli ingressi, l'esecuzione della medesima sequenza di istruzioni produce invariabilmente lo stesso identico risultato. Nessun algoritmo puramente software può quindi creare entropia dal nulla; può soltanto trasformarla, mescolarla o espanderla.

In crittografia e ingegneria dei sistemi si distinguono tre classi fondamentali di generatori:

1. **TRNG (True Random Number Generator)**: dispositivo hardware che estrae bit da fenomeni fisici termici/quantistici intrinsecamente stocastici e non deterministici (rumore termico di Johnson-Nyquist nei resistori, rumore shot nei semiconduttori, effetto valanga nelle giunzioni p-n polarizzate inversamente, deriva di fase di oscillatori ad anello metastabili).
* Limite operativo: non si tratta di un limite del fenomeno fisico misurato,ma del circuito di misura e di digitalizzazione che si occupa della trasduzione di quel fenomeno in bit grezzi. Il rumore termico o quantistico e' intrinsecamente stocastico, ma per convertire una tensione analogica minuscola in bit grezzi servono amplificatori,comparatori e flip-flop. Le inevitabili microasimmetrie costruttive del silicio ,la deriva termica o l'accoppiamento con il clock della scheda madre spostano leggermente la soglia di scatto, facendo prevalere in termini statistici i bit 0 ai bit 1 o viceversa,o creando correlazioni tra bit consecutivi.I bit grezzi prodotti da un sensore fisico presentano quasi sempre questo bias statistico e correlazioni temporali dovute a temperatura, tensione di alimentazione o interferenze elettromagnetiche. Richiedono quindi un passaggio di condizionamento (entropy extractor, tipicamente una funzione di hash crittografica,che compatti i bit grezzi eliminando quegli sbilanciamenti) e hanno un throughput troppo basso per cifrare flussi dati ad alta velocità.

2. **PRNG (Pseudo-Random Number Generator)**: algoritmo deterministico con uno stato interno di dimensione finita pari a N bit in ram che dunque puo' generare al massimo 2^N combinazioni possibili di stato,prima che, per il principio dei cassetti, l'algoritmo ricada in uno stato gia' visitato(es. Linear Congruential Generator LCG, Mersenne Twister MT19937, xorshift) . A partire da un valore iniziale (seed), genera dunque una sequenza periodica,cioe' che prima o poi ricomincia da capo identica a se stessa, con buone proprietà statistiche di uniformità (test Chi-quadro, test di Diehard).
* Inidoneità crittografica: un PRNG statistico non è crittograficamente sicuro. Osservando una finestra ridotta di output (es. 624 word a 32 bit per MT19937), un attaccante può ricostruire l'intero stato interno tramite algebra lineare su GF(2) e predire sia tutti i valori futuri sia tutti quelli passati.

3. **CSPRNG (Cryptographically Secure Pseudo-Random Number Generator)**: algoritmo deterministico che espande un seme breve ad alta entropia (tipicamente 256 bit) in un flusso arbitrariamente lungo di bit computazionalmente indistinguibili da una variabile aleatoria uniforme ideale. Un CSPRNG moderno deve soddisfare quattro requisiti formali:
* *Indistinguibilità polinomiale*: nessun algoritmo probabilistico in tempo polinomiale (PPT) può distinguere l'output del CSPRNG da una sequenza autenticamente casuale con vantaggio non trascurabile.
* *Next-Bit Test (Teorema di Yao, 1982)*: dati i primi k bit generati, non esiste alcun algoritmo efficiente in grado di predire il (k+1)-esimo bit con probabilità significativamente superiore a 1/2.
* *Backtracking Resistance (Forward Secrecy)*: se lo stato interno del generatore viene compromesso al tempo t, deve essere computazionalmente impossibile ricostruire i bit generati ai tempi t' < t.
* *Prediction Resistance (Backward Secrecy)*: se lo stato interno viene compromesso al tempo t, l'iniezione di nuova entropia fisica al tempo t + Delta t deve ripristinare completamente l'impredicibilità degli output futuri.


### Entropia di Shannon vs Min-Entropy

L'entropia di Shannon e' la misura dell'**incertezza media** (o "sorpresa media") di una sorgente casuale, misurata in bit: indica quante domande "sì/no" servono in media per indovinare il risultato estratto. Una moneta truccata che dà sempre testa ha entropia 0 bit (nessuna sorpresa); una moneta equa ha entropia 1 bit; un dado equo a 8 facce ha entropia 3 bit.

Nella progettazione di un generatore crittografico, l'entropia classica di Shannon H(X) è inadeguata per la sicurezza: una distribuzione fortemente sbilanciata in cui un singolo valore ha probabilità 0.5 e gli altri 2^256 -1 valori sono equiprobabili possiede un'entropia di Shannon pari approssivativamente a 128 bit, ma un attaccante indovinerebbe l'output al primo tentativo nel 50% dei casi.

Immaginiamo  una lotteria truccata che estrae una chiave a 256 bit: il valore 0x000...000 esce il 50% delle volte (probabilità 0.5), mentre l'altro 50% è diviso equamente tra tutti gli altri miliardi di miliardi di numeri possibili.

Se fai la media su migliaia di estrazioni (entropia di Shannon), metà delle volte esce un numero totalmente imprevedibile, quindi la media matematica resta altissima (~129 bit).

Ma a un attaccante non interessa la media: gli basta scommettere sempre su 0x000...000 e indovinerà la chiave al primo tentativo una volta su due (50%). L'entropia di Shannon maschera i picchi di probabilità perché fa una media pesata dell'informazione su tutti i possibili esiti,mascherando il fatto che la sicurezza reale contro il best-guess attack e' crollata ad un solo bit.

Gli standard crittografici (NIST SP 800-90B) adottano pertanto la **Min-Entropy**, cioe' la misura dell'incertezza definita sul *caso peggiore* (cioe' tenendo conto solo l'evento singolo più probabile di tutta la distribuzione e ignorando la media). Risponde alla domanda: "Qual è la probabilità massima che un attaccante indovini il valore al primo colpo scommettendo sull'esito più frequente?". Nell'esempio della lotteria truccata precedente, siccome l'esito più probabile esce 1 volta su 2 (50%), la min-entropy dell'intero generatore crolla a 1 solo bit. Per una chiave crittografica da 256 bit servono 256 bit di min-entropy (nessun singolo valore deve avere probabilità superiore a 1 su 2^256).
Per generare una chiave simmetrica a 256 bit (come richiesta da ChaCha20 o AES-256) priva di bias sfruttabile, il pool di entropia del sistema operativo deve accumulare almeno 256 bit di min-entropia prima di inizializzare il CSPRNG.


## 2. Architettura di `/dev/urandom` nel Kernel Linux (`drivers/char/random.c`)

In Linux i dispositivi si dividono in **block device** (dischi, NVMe: trasferiscono dati a blocchi fissi da 512/4096 byte, supportano accesso casuale tramite lseek e passano per la page cache del kernel) e **character device** (tastiere, porte seriali, terminali: espongono un flusso sequenziale non bufferizzato di byte, senza indirizzamento a blocchi).
Un device file in /dev non ha blocchi dati su disco: il suo inode contiene solo il tipo (S_IFCHR) e un intero a 32 bit (dev_t) diviso in due campi:
- Major number (1) — quale driver risponde: identifica il driver del kernel incaricato di gestire quel file. In Linux il Major 1 è storicamente assegnato al driver mem (drivers/char/mem.c), che gestisce i dispositivi virtuali legati alla memoria e alla generazione dati.
- Minor number (9) — quale specifica funzione del driver: viene passato come parametro al driver per distinguere i vari dispositivi che gestisce sotto lo stesso Major. Sotto Major 1 convivono infatti:
    1, 1 --->  /dev/mem (memoria fisica)
    1, 3 ---> /dev/null (scarta tutto ciò che scrivi, ritorna EOF in lettura)
    1, 5 ---> /dev/zero (flusso infinito di byte 0x00)
    1, 7 ---> /dev/full (ritorna sempre errore ENOSPC)
    1, 8 ---> /dev/random
    1, 9 ---> /dev/urandom
    Quando faccio open("/dev/urandom"), il VFS legge la coppia (1, 9) dall'inode, cerca il driver registrato all'indice 1 nella tabella chrdevs[] del kernel, passa il minor 9 alla funzione memory_open() e aggancia al tuo file descriptor la struct file_operations specifica di urandom.
Per il principio Unix "everything is a file", /dev/urandom appare nel filesystem (devtmpfs) come un file speciale con un proprio inode, permettendoci di usare le normali syscall POSIX (open, read, close). Tuttavia non corrisponde ad alcun hardware fisico né occupa spazio su disco: quando chiami read() su quel file descriptor, il Virtual File System (VFS) intercetta la chiamata e invoca direttamente una funzione C del kernel in Ring 0 (urandom_read()), che calcola i byte al volo in RAM e te li copia nel buffer.
Nel sistema operativo Linux dunque, `/dev/random` e `/dev/urandom` (unlimited random) sono character device virtuali(o pseudo-device) gestiti direttamente dal sottosistema drivers/char/random.c del kernel (senza alcun file fisico su disco):quando un processo user-space invoca `open("/dev/urandom", O_RDONLY)` e successivamente `read(fd, key, 32)`, la chiamata attraversa il Virtual File System (VFS) ed esegue direttamente la routine `urandom_read()` in Ring 0.

### Evoluzione Storica e Rivoluzione Architetturale (Linux 4.8 --> 5.17+)

L'implementazione del RNG di Linux ha attraversato tre ere architetturali nettamente distinte:

1. **Era Legacy (Kernel < 4.8, design originale di Matt Mackall, 1994)**:
Basata su tre pool circolari mescolati tramite LFSR e funzioni di hash SHA-1 per entrambi gli stadi di estrazione(input_pool -> blocking/unblocking_pool -> user_space): `input_pool` (4096 bit), `blocking_pool` (1024 bit, collegato a `/dev/random`) e `nonblocking_pool` (1024 bit, collegato a `/dev/urandom`).
Un **pool** è semplicemente un buffer di memoria (un array di byte) nel kernel usato come "frullatore" per accumulare e concentrare l'incertezza proveniente dall'hardware. Quando arriva un nuovo dato rumoroso (es. il timestamp di un interrupt), il kernel non lo accoda semplicemente, ma lo mescola con tutto ciò che è già nel buffer tramite XOR, rotazioni bitwise e funzioni di hash (BLAKE2s). In questo modo l'incertezza di migliaia di eventi sporchi viene distillata in un unico blocco compatto ad alta densità di entropia. Ogni core della CPU ha un suo mini-buffer locale (fast_pool) per non rallentare gli interrupt con lock globali, che poi riversa periodicamente nel pool centrale.
Nell'architettura legacy del kernel Linux (design originale di Matt Mackall, rimasto in vigore fino al kernel 4.8 / 5.17), i tre pool erano tre distinti buffer circolari in RAM organizzati su due livelli: un serbatoio centrale (input_pool) che raccoglieva il rumore hardware e due buffer di uscita paralleli (blocking_pool e nonblocking_pool) collegati ai due device user-space.

L'**input_pool** (4096 bit / 512 byte) e' il serbatoio centrale, l'unico buffer che riceve direttamente gli eventi grezzi dall'hardware (delta temporali degli interrupt, tastiera, mouse, dischi). Mescola ogni nuovo dato nei suoi 512 byte tramite un registro a scorrimento lineare (LFSR/GFSR) e aggiorna un contatore euristico dei bit di entropia accumulati. Lo user-space non legge mai direttamente da qui: l'input_pool serve solo a rifornire i due pool sottostanti.

Il **blocking_pool** (1024 bit / 128 byte) e' il buffer dedicato a /dev/random : un buffer secondario alimentato dall'input_pool. Quando un processo chiama read() su /dev/random, il kernel comprime il contenuto dell' input pool tramite SHA-1 (re-iniettando metà dell'hash nel pool come feedback per backtracking resistance e consegnando l'altra metà all'utente) e decrementa il contatore di entropia. Quando il blocking_pool si svuota, chiede un travaso dall'input_pool; se anche l'input_pool scende sotto la soglia minima, il kernel sospende il thread chiamante (wait_event_interruptible) bloccando la read() finché nuovi interrupt hardware non ricaricano l'input_pool.

Il **nonblocking_pool** (1024 bit / 128 byte) e' il secondo buffer di uscita, dedicato a /dev/urandom, parallelo al blocking_pool e anch'esso rifornito dall'input_pool tramite SHA-1, ma governato da due regole opposte:

- l'input pool non puo' mai essere prosciugato: se l'entropia nell'input_pool scende sotto una soglia di guardia (es. 128 bit), il travaso verso il nonblocking_pool si ferma per lasciare gli ultimi bit disponibili esclusivamente al blocking_pool.
- se non riceve nuova entropia dall'input_pool, il nonblocking_pool non mette in attesa il processo, ma continua a frullare ciclicamente il proprio stato interno da 128 byte con SHA-1 (mescolando il contatore temporale del kernel) erogando byte senza sosta.

Perché esistevano due pool di uscita separati?
Servivano a evitare che una lettura massiva su /dev/urandom (es. dd if=/dev/urandom of=/dev/null) potesse svuotare l'unico serbatoio di uscita, mandando in starvation (blocco permanente) i processi ad alta priorità crittografica che in quel momento stavano leggendo da /dev/random (come la generazione di chiavi SSH o PGP al boot). Quando il kernel ha sostituito l'estrazione SHA-1 con il cifrario a flusso ChaCha20 (4.8) e ha eliminato il contatore decrementale (5.17), blocking_pool e nonblocking_pool sono stati fusi e rimossi.

* *Difetto fondamentale:* Il kernel manteneva un contatore euristico di "bit di entropia disponibili" e decrementava tale contatore ad ogni lettura da `/dev/random`, bloccando il processo in attesa di nuovi interrupt hardware. Questo modello confondeva l'entropia fisica con un fluido consumabile: una volta che un CSPRNG è correttamente inizializzato con 256 bit di min-entropia, può generare miliardi di gigabyte senza "esaurire" l'entropia. Il blocco di `/dev/random` causava deadlock cronici su server headless e macchine virtuali al boot.

2. **Era ChaCha20 CRNG (Kernel 4.8 – 5.16, Ted Ts'o)**: SHA-1 viene abbandonato per l'estrazione e `/dev/urandom` viene migrato su un **CRNG (*Cryptographic Random Number Generator*)** basato sul cifrario a flusso **ChaCha20**, con pool locali per singola CPU (*per-CPU CRNG*) per eliminare la contesa sui lock nei sistemi multi-core.Nonblockingpool viene eliminato, resta tuttavia in vita il `blocking_pool` separato per `/dev/random` che continua ad usare SHA1.

3. **Era Moderna Unificata (Kernel >= 5.17 / 6.x, Jason Donenfeld)**: il sottosistema viene completamente riscritto e unificato:
- il `blocking_pool` separato viene eliminato.
- l'intera logica LFSR + SHA1 di input pool viene sostituita da BLAKE2s.
- il contatore di entropia non viene più decrementato durante le letture.
- `/dev/random` e `/dev/urandom` attingono oggi esattamente dallo stesso identico ChaCha20 CRNG.

In sostanza nei vecchi kernel Linux (< 5.17), il sistema considerava l'entropia alla stregua di una tanica d'acqua e teneva un contatore di bit di entropia: ogni evento hardware aggiungeva bit al contatore e ogni lettura su /dev/random li sottraeva. Arrivato a zero, la tanica era vuota e /dev/random bloccava i programmi aspettando nuovi interrupt.
La realta' moderna e' che un CSPRNG come ChaCha20 non è una tanica, è un moltiplicatore crittografico. Una volta inizializzato con 256 bit di vera entropia fisica, il suo stato interno è computazionalmente indistinguibile dal caso puro: da quei soli 256 bit iniziali può generare terabyte di chiavi senza mai "consumare" o indebolire la propria sicurezza. Il kernel continua comunque a mescolare nuova entropia ogni minuto solo per rigenerare lo stato in caso di furto della RAM (prediction resistance), non perché l'entropia finisca leggendo byte.

L'unica **differenza residua tra i due device random e urandom** risiede esclusivamente nella fase di **early boot** (i primi millisecondi dall'accensione del sistema, prima che l'`input_pool` abbia raccolto 256 bit di entropia):

| Fase del Sistema | `/dev/random` | `/dev/urandom` | `getrandom(buf, len, 0)` |

| **CRNG non ancora inizializzato** (`crng_init < 2`, early boot) | **Blocca** il thread finché non sono raccolti 256 bit di entropia. | **Non blocca**: restituisce immediatamente byte pseudo-casuali provenienti dalle sorgenti hw/boot disponibili istantaneamente (loggando un warning nel kernel ring buffer). | **Blocca** finché il CRNG non è inizializzato (comportamento ideale). |
| **CRNG inizializzato** (`crng_init == 2`, normale operatività ,stato full seeded) | **Non blocca mai**; legge dal ChaCha20 CRNG. | **Non blocca mai**; legge dal ChaCha20 CRNG. | **Non blocca mai**; legge dal ChaCha20 CRNG. |


## 3. Raccolta dell'Entropia Fisica (*Entropy Harvesting*)

Per alimentare l'`input_pool` senza dipendere da un singolo punto di guasto (*Single Point of Failure*) né fidarsi ciecamente del silicio del produttore della CPU, il kernel Linux aggrega continuamente rumore fisico proveniente da quattro sorgenti eterogenee:

### A. Interrupt Timing Jitter (`add_interrupt_randomness`)

Ogni volta che una periferica hardware genera un interrupt asincrono (completamento di un comando DMA su disco NVMe, ricezione di un frame Ethernet sulla scheda di rete, pressione di un tasto sulla tastiera, movimento del mouse), l'handler di interrupt del kernel campiona un contatore temporale ad altissima risoluzione tramite `random_get_entropy()` (su x86-64 l'istruzione **`RDTSC`**, *Read Time-Stamp Counter*, che conta i cicli di clock della CPU con granularità inferiore al nanosecondo).

* L'incertezza fisica nasce dalla deriva termica indipendente tra l'oscillatore al quarzo della CPU e i quarzi delle periferiche, dalle contese sul bus PCI Express, dalle latenze meccaniche/flash e dalla schedulazione degli interrupt.
* Poiché gli interrupt avvengono migliaia di volte al secondo, il kernel accumula i delta temporali in un buffer locale per singolo core (`fast_pool`) usando sole operazioni bitwise (rotazioni e XOR a costo quasi nullo) per non rallentare l'ISR (*Interrupt Service Routine*), riversandoli periodicamente nel pool centrale.

### B. Istruzioni Hardware Dedicate della CPU (`RDRAND` / `RDSEED` / `RNDR`)

Le CPU x86-64 moderne (Intel Ivy Bridge+, AMD Ryzen+) integrano un DRNG (*Digital Random Number Generator*) direttamente nel die, basato su un circuito metastabile auto-oscillante che campiona il rumore termico del silicio e lo condiziona tramite AES-CBC-MAC:

* `RDSEED`: restituisce bit direttamente dal condizionatore hardware (entropia fisica grezza).
* `RDRAND`: restituisce l'output di un DRBG hardware AES-CTR alimentato dal condizionatore.

**Modello di minaccia (*Zero-Trust Silicon*)**: il kernel Linux non espone mai direttamente l'output di `RDRAND` all'utente. Se il microcodice o il circuito hardware della CPU contenesse una backdoor o un guasto silenzioso che producesse zeri costanti, un uso diretto comprometterebbe tutte le chiavi del sistema. Linux utilizza invece `RDRAND`/`RDSEED` come **uno degli ingredienti** miscelati tramite hash crittografico insieme al jitter degli interrupt: in base alle proprietà delle funzioni di hash, mescolare una sorgente compromessa o costante con una sorgente ad alta entropia non riduce mai l'entropia complessiva del risultato.

### C. CPU Execution Jitter (`jitterentropy`)

Su sistemi privi di periferiche I/O attive o in ambienti virtualizzati isolati dove `RDRAND` è disabilitato, il kernel utilizza il modulo `jitterentropy`: un loop che esegue accessi pseudo-casuali alla memoria e operazioni aritmetiche misurando le micro-variazioni di tempo di esecuzione tramite `RDTSC`. Il caos deriva dall'interazione non deterministica tra pipeline superscalari, *out-of-order execution*, collisioni nelle cache L1/L2/L3, miss nel TLB e variazioni dinamiche di tensione/frequenza (DVFS).

### D. Firmware Boot Entropy (`EFI_RNG_PROTOCOL` / `kaslr-seed`) e `vmgenid`

* **Early Boot**: il bootloader (GRUB, systemd-boot) interroga il firmware UEFI (`EFI_RNG_PROTOCOL`) o legge un seed salvato allo spegnimento precedente e lo passa al kernel prima ancora che venga montato il filesystem root, garantendo che il CRNG sia già pronto (`crng_ready() == true`) prima dell'avvio del PID 1 (`init`/`systemd`).
* **VM Snapshot Safety (`vmgenid`)**: quando una macchina virtuale viene clonata o ripristinata da uno snapshot, due istanze identiche ripartono con lo stesso identico stato di RAM. L'hypervisor notifica il kernel guest tramite un interrupt ACPI (`vmgenid` — *Virtual Machine Generation ID*), forzando un **re-seeding immediato** del CRNG affinché le due VM non generino mai la stessa chiave crittografica.


## 4. Pipeline Crittografica Interna: BLAKE2s e Fast-Key-Erasure ChaCha20

Il **seed** e' il valore iniziale segreto (un blocco di 256 bit / 32 byte nel caso di ChaCha20) caricato nello stato interno dell'algoritmo deterministico per avviarlo. A parità di seed, un algoritmo deterministico produce sempre la stessa sequenza; se il seed è casuale e segreto, l'intera sequenza diventa impredicibile. Lo genera il kernel Linux stesso al boot. Nei primi istanti dall'accensione, il kernel raccoglie i primi eventi fisici nell'input_pool (entropia passata dal firmware UEFI/bootloader, jitter dei primi interrupt hardware dei driver, RDSEED/RDRAND e jitterentropy). Appena il kernel stima di aver accumulato almeno 256 bit di min-entropy, passa l'intero pool dentro l'hash crittografico BLAKE2s: i 32 byte di hash che ne escono sono il seed iniziale con cui viene inizializzata la chiave del ChaCha20 CRNG (e che viene poi rigenerato ogni 60 secondi con nuova entropia fisica).
Il percorso interno dei dati dall'hardware fisico fino al buffer `key[32]` del processo user-space segue una pipeline a due stadi completamente priva di lock globali sul percorso critico di lettura:

```text
[IRQ Jitter] ──┐
[RDRAND/RDSEED]┼──► [fast_pool (per-CPU)] ──► [BLAKE2s Input Pool]
[jitterentropy]┘                                      │
                                       (reseed ogni 60s o al boot)
                                                      ▼
                                            [base_crng (Master Key)]
                                                      │
                                        ┌─────────────┴─────────────┐
                                        ▼                           ▼
                               [CPU 0 crng_state]          [CPU N crng_state]
                               (Key_t a 256 bit)           (Key_t a 256 bit)
                                        │
                             read("/dev/urandom", 32)
                                        │
                                        ▼
                        ChaCha20_Block(Key_t, counter=0)
                        ┌───────────────┴───────────────┐
                        ▼                               ▼
                 Primi 32 byte                   Ultimi 32 byte
              (Sovrascrivono Key_t            (Copiati in user-space
               -> Key_{t+1} in RAM)            nel buffer del chiamante)

```

### Stadio 1: Estrazione tramite BLAKE2s

Tutti gli eventi fisici raccolti confluiscono in un contesto **BLAKE2s** (funzione di hash crittografica a 256 bit progettata su una variante della funzione di round di ChaCha, circa 3 volte più veloce di SHA-256 sulle CPU senza istruzioni SHA-NI). Quando l'entropia accumulata raggiunge la soglia di 256 bit, BLAKE2s finalizza lo stato per derivare una nuova chiave master a 256 bit (`base_crng`) e incrementa il contatore di generazione (`crng_generation`).

### Stadio 2: Algoritmo *Fast-Key-Erasure* di Bernstein

Per garantire la **Forward Secrecy** (resistenza al *backtracking*) anche nel caso in cui un attaccante riesca a leggere la memoria fisica del kernel tramite un exploit o un attacco DMA (*Cold Boot Attack*), il kernel implementa il protocollo *Fast-Key-Erasure* di Daniel J. Bernstein ad ogni singola chiamata `read()`:

1. Ogni core della CPU mantiene una propria chiave privata a 256 bit K_t (allineata a `crng_generation`).
2. Quando un processo chiede N byte, il kernel calcola un primo blocco B_0 da 64 byte di ChaCha20 con chiave K_t, nonce nullo e counter = 0.
3. **Cancellazione immediata della chiave**: i primi 32 byte di B_0 vengono immediatamente scritti sopra K_t, diventando la nuova chiave K_{t+1} per la lettura successiva. Poiché la funzione di blocco di ChaCha20 è protetta dal *feed-forward* di Davies-Meyer (non invertibile), conoscere K_{t+1} non permette in alcun modo di risalire a K_t.
4. **Consegna del keystream**: i restanti 32 byte vengono copiati nel buffer user-space tramite `copy_to_user()`. Se il processo ha richiesto più di 32 byte (es. N > 32), il kernel genera blocchi aggiuntivi incrementando il counter interno (`counter = 1, 2, ...`) sempre usando la chiave effimera K_t, poi azzera K_t dallo stack prima di restituire il controllo allo user-space.


## 5. Analisi Comparativa delle Interfacce User-Space

| Interfaccia | Meccanismo | Sicurezza Crittografica | Comportamento Early-Boot | Criticità Sistemistiche |

| **`/dev/urandom`** (`open` + `read`) | File descriptor VFS (`chrdev 1:9`) | **Massima** (ChaCha20 CSPRNG del kernel) | Non bloccante (restituisce subito byte) | Richiede un FD disponibile (può fallire con `EMFILE` / `ENFILE` o dentro un `chroot` vuoto senza `/dev`). |
| **`getrandom(buf, len, 0)`** (`<sys/random.h>`) | Syscall diretta (`SYS_getrandom = 318` su x86-64) | **Massima** (identico backend ChaCha20) | Blocca finché il CRNG non ha 256 bit, poi non blocca mai | Non richiede alcun file descriptor né `/dev` montato; immune ad attacchi di esaurimento FD. |
| **`/dev/random`** (`open` + `read`) | File descriptor VFS (`chrdev 1:8`) | **Massima** (identico a `/dev/urandom` da Linux 5.17) | Blocca finché il CRNG non è inizializzato | Storicamente soggetto a starvation su kernel legacy (< 5.17). |
| **`RDRAND` inline ASM** | Istruzione CPU diretta | **Dipendente dal silicio** (nessun mixing OS) | Sempre disponibile (se supportato da CPUID) | Fiducia cieca nel produttore hardware; richiede check `CPUID` e fallback software. |
| **`rand()` / `srand(time(NULL))**` | PRNG deterministico in `libc` | **Nulla** (completamente predecibile) | N/A | Stato a 31–128 bit; seme `time(NULL)` brute-forceabile in < 1ms. |

### Scelta Architetturale in woody_woodpacker

Nel contesto di un packer ELF scritto in C puro, l'apertura diretta di `/dev/urandom` tramite le primitive POSIX di basso livello `open("/dev/urandom", O_RDONLY)` e `read(urand_fd, key, 32)` rappresenta il compromesso ottimale:

1. Sfrutta direttamente il **ChaCha20 CSPRNG** del kernel Linux, garantendo che i 256 bit estratti possiedano la massima min-entropia disponibile sul sistema.
2. Evita dipendenze da header/wrapper glibc più recenti (`<sys/random.h>` / `getrandom()`) mantenendo la piena conformità con le sole syscall POSIX standard (`open`, `read`, `close`).
3. Il kernel Linux garantisce esplicitamente che qualsiasi lettura da `/dev/urandom` fino a 256 byte (`MAX_RW_COUNT` / fast path) sia:
- **atomica** : l'operazione avviene come un unica transizione indivisibile rispetto ad altri thread o core che accedono allo stesso stato,perche' l'estrazione del blocco dal CRNG locale del core e la rotazione istantanea della chiave K(t)---> K(t+1) avvengono con preemption/interrupt disabilitati localmente,per cui non possono esserci race condition,perche' due thread non potranno leggere mai dallo stesso keystream.
- **non interrompibile da segnali** (`EINTR`): normalmente, se un processo esegue una syscall lenta (es. read() su una socket, una pipe o un terminale) e riceve un segnale asincrono mentre è in attesa, il kernel interrompe la syscall a metà; read() ritorna -1 con errno = EINTR oppure ritorna meno byte di quelli richiesti, una **short read**, se ne aveva già copiati alcuni. 
Nella programmazione del kernel, un **fast path** (percorso veloce) è un ramo condizionale dedicato al **caso comune e di piccole dimensioni** che esegue l'operazione in un solo colpo, saltando tutta l'infrastruttura pesante (loop multi-blocco, cessione volontaria della CPU allo scheduler, controllo dei segnali) necessaria invece nello **slow path** (percorso lento) per trasferimenti grandi.

Dentro `drivers/char/random.c` (nella funzione `get_random_bytes_user()`), una `read()` su `/dev/urandom` prende strade diverse in base a quanti byte chiedo.
Il kernel ha un `if` esplicito dedicato alle richieste che stanno dentro la dimensione della chiave di ChaCha20 (`CHACHA_KEY_SIZE` = 32 byte):

1. **Blocco locale del core (`local_lock_irqsave`)**: disabilita preemption e interrupt locali sulla CPU corrente affinché nessun altro thread o ISR possa toccare lo stato del CRNG mentre viene aggiornato.
2. **Un solo blocco ChaCha20 (`crng_make_state`)**: esegue una singola funzione di blocco di ChaCha20 da 64 byte: i primi 32 byte sovrascrivono la chiave del core (*Fast-Key-Erasure*), gli altri 32 byte vengono scritti in un buffer `tmp[32]` sullo stack del kernel.
3. **Copia e uscita immediata**: riabilita gli interrupt, copia i 32 byte nel tuo buffer `key` in user-space (`copy_to_iter`), azzera `tmp` con `memzero_explicit()` e ritorna `32`. Non entra in nessun ciclo `while`, non interroga lo scheduler e non controlla segnali pendenti.

Anche quando chiedo più di 32 byte (entrando nel ciclo che genera blocchi da 64 byte), l'ABI di Linux garantisce formalmente che qualsiasi `read()` su `/dev/urandom` **fino a 256 byte** venga completata atomica e indivisibile, senza mai essere interrotta da segnali POSIX (`EINTR`) né spezzata in una *short read* (meno byte di quelli richiesti). La soglia è fissata a 256 byte affinché chiunque legga chiavi crittografiche (128, 256 o 512 bit) ottenga sempre tutti i byte in una sola `read()` senza doverla avvolgere in un ciclo di retry.

Se un processo chiede megabyte di byte casuali, generare tutto in un unico blocco continuo senza mai fermarsi congelerebbe quel core della CPU impedendo lo scheduling di altri processi e rendendo il processo immune anche a `Ctrl+C` (`SIGINT`). Oltre la soglia di guardia di 256 bytes, il ciclo di generazione attiva due controlli periodici:

* **`cond_resched()`**: cede volontariamente la CPU allo scheduler del kernel se ci sono altri task pronti a girare.
* **`signal_pending(current)`**: verifica se il processo ha ricevuto un segnale asincrono; in caso affermativo interrompe la generazione a metà, restituendo solo i byte copiati fino a quel momento (*short read*) oppure `-1` con `errno = EINTR` se non aveva ancora copiato nulla.

Nel percorso veloce di /dev/urandom (<= 256 byte), il kernel non mette mai il thread in stato di attesa interrompibile (TASK_INTERRUPTIBLE) e non controlla signal_pending() a metà esecuzione: completa sempre la generazione e la copia di tutti i 32 byte prima di tornare in user-space (dove l'eventuale segnale pendente verrà poi gestito normalmente). restituendo sempre l'esatto numero di byte richiesti in un'unica invocazione.


## 6. Pitfall Operativi e Hardening della Gestione Chiavi in RAM

1. **Zeroizzazione della Chiave post-cifratura (*Memory Scrubbing*)**: una volta cifrato il segmento eseguibile in RAM tramite `ft_chacha20_xor()`, l'array locale `uint8_t key[32]` sullo stack del packer non serve più. Lasciarlo sporco sullo stack espone la chiave segreta in caso di *core dump* o lettura della memoria del processo. È buona prassi azzerarlo tramite un puntatore `volatile` (che impedisce al compilatore di rimuovere la pulizia per *Dead-Store Elimination*):

```c
volatile uint8_t *vkey = (volatile uint8_t *)key;
for (size_t i = 0; i < 32; i++)
    vkey[i] = 0;

```
Il compilatore (GCC/Clang) ottimizza il codice secondo la regola "as-if" dello standard C (ISO C11 §5.1.2.3): è libero di riordinare, trasformare o eliminare qualsiasi istruzione purché il comportamento osservabile della macchina astratta (I/O, accessi volatile, operazioni atomiche) resti identico.Se dichiaro un buffer sullo stack (uint8_t key[32];), lo uso in ft_chacha20_xor() e prima di return 0; scrivo :

```c
memset(key, 0, sizeof(key));
```
durante il passo di Dead Store Elimination (DSE) sull'Intermediate Representation (IR), l'analisi di liveness del compilatore rileva che:
- memset scrive 0 nei 32 byte di key.
- subito dopo il tempo di vita (lifetime) di key termina e nessuna istruzione legge più quei byte prima che lo stack frame venga distrutto.Per il compilatore quelle scritture sono dead store (scritture morte senza effetto osservabile). Con -O1, -O2 o -O3, GCC e Clang cancellano fisicamente la chiamata a memset dall'assembly generato, lasciando i 32 bytes della chiave intatti nella RAM dello stack (esposti a core dump, bug di lettura fuori dai limiti o riutilizzo dello stack non inizializzato da parte di funzioni successive).
Cosa fa volatile
Per lo standard C, ogni lettura o scrittura attraverso un puntatore qualificato `volatile` è definita come un effetto collaterale osservabile (observable side effect):

```c
void secure_zero(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--)
        *p++ = 0;
}
```
Qualificando p come volatile uint8_t *, il compilatore è obbligato ad assumere che quell'area di memoria sia osservata esternamente (da hardware, DMA o signal handler) e non può rimuovere né comprimere nessuna delle len scritture a zero, indipendentemente dal livello di ottimizzazione (-O2, -O3, -flto).
In alternativa, su glibc/BSD esiste `explicit_bzero(key, sizeof(key))`, oppure la barriera di memoria inline `asm volatile("" : : "r"(key) : "memory")`; subito dopo memset, che dichiara al compilatore che l'istruzione assembly può leggere l'intera memoria puntata da key, impedendo alla DSE di eliminare il memset.


2. **Permessi di Lettura e Failure Handling**: non bisogna mai ignorare il valore di ritorno di `open("/dev/urandom", O_RDONLY)` o di `read()`: in ambienti sandboxed, container minimali privi di `/dev` montato o processi con limite `ulimit -n` esaurito (`EMFILE`), `open()` restituisce `-1`. Continuare l'esecuzione con un buffer `key` non inizializzato cifrerebbe il binario con dati spazzatura dello stack (o zeri), compromettendo la segretezza della chiave.

3. **Sicurezza rispetto a `fork()`**: a differenza dei PRNG mantenuti in user-space (come OpenSSL `RAND_bytes` prima della protezione `pthread_atfork`), in cui un `fork()` duplica lo stato interno nello spazio indirizzi del figlio generando identiche sequenze casuali in padre e figlio, ogni `read()` su `/dev/urandom` entra nel kernel dove l'algoritmo *Fast-Key-Erasure* ruota istantaneamente la chiave K_t --> K_{t+1}, rendendo matematicamente impossibile che due processi ricevano la stessa chiave.



Sono tre concetti molto più semplici di quanto sembrino: li smonto uno per uno con numeri e byte veri presi direttamente dal tuo `stub.s`.

---

### 1. PIE vs ASLR

Uno è una **caratteristica del file**, l'altro è una **caratteristica del kernel**.

* **PIE** (*Position-Independent Executable*): riguarda il **file compilato** (flag `-fPIE -pie`, tipo ELF `ET_DYN`). Vuol dire che dentro il binario non ci sono indirizzi fissi inchiodati ("salta a `0x401234`"), ma solo riferimenti relativi (`[rip + offset]`) o rilocazioni. In pratica: *"questo programma funziona ovunque lo appoggi in RAM"*.
* **ASLR** (*Address Space Layout Randomization*): riguarda il **kernel Linux** mentre lancia il programma. È il dado che sceglie un indirizzo `base` **casuale** per stack, heap, librerie condivise e — *solo se il binario è PIE* — anche per l'eseguibile principale.

Ecco perché non sono sinonimi: esistono tutte e 4 le combinazioni.

| Eseguibile | ASLR del kernel | Dove parte in RAM (`base`) |
| --- | --- | --- |
| **PIE (`ET_DYN`)** | **Attivo** (default Linux) | Casuale a ogni avvio (es. `0x55a8f1...`, poi `0x55cf20...`) |
| **PIE (`ET_DYN`)** | **Spento** (es. in `gdb` o con `setarch -R`) | Fisso ma **non zero** (su Linux x86-64: tipicamente `0x555555554000`) |
| **non-PIE (`ET_EXEC`)** | **Attivo** | Sempre fisso al `p_vaddr` del file (`base = 0`, es. `0x400000`); cambiano solo stack/heap/librerie |
| **non-PIE (`ET_EXEC`)** | **Spento** | Tutto fisso (`base = 0`) |

Anche la parola **"statico"** è un'altra cosa ancora: significa solo che la `libc` è copiata dentro il file invece di essere caricata da `ld.so`. Un binario statico può essere non-PIE (`-static` → `ET_EXEC`, `base = 0`) oppure PIE (`-static-pie` → `ET_DYN`, `base` casuale con ASLR). Per lo stub, l'unica distinzione che conta per il valore di `base` è **`ET_EXEC` (`base = 0`) vs `ET_DYN` (`base != 0`)**.

---

### 2. `displacement`, `disp8` e `mod` (come funziona un accesso in memoria x86-64)

Nelle tue istruzioni tra parentesi quadre la CPU calcola sempre questa formula:

$$\text{indirizzo} = \text{Base} + (\text{Index} \times \text{Scale}) + \mathbf{\text{Displacement}}$$

* **`displacement`**: è semplicemente il **numero fisso** che sommi tra le quadre (`+ 64`, `+ 48`, `- 16`). Non c'è niente di astratto: in `[rsp + 64 + rcx*4]` il displacement è **`64`** (`0x40`).
* **`disp8` / `disp32`**: è **quanti byte occupa quel numero costante** nel codice macchina.
* Se entra in 1 byte con segno (`-128 .. +127`, come `64`), viene scritto in 1 byte → **`disp8`**.
* Se è più grande (es. `1000`), viene scritto in 4 byte → **`disp32`**.


* **`ModR/M`** e **`mod`**: subito dopo il byte dell'opcode, la CPU legge un byte chiamato `ModR/M`, diviso in tre pezzetti di bit: `[mod : 2 bit] [reg : 3 bit] [r/m : 3 bit]`. I 2 bit di **`mod`** dicono solo se e quanto `displacement` segue alla fine dell'istruzione:

| Valore dei bit `mod` | Significato |
| --- | --- |
| **`00`** | Nessun `displacement` (salvo casi speciali per `rbp`/`r13` o indirizzamento `rip`-relative) |
| **`01`** | Segue **`disp8`** (1 byte esteso con segno) |
| **`10`** | Segue **`disp32`** (4 byte esteso con segno) |
| **`11`** | Non c'è nessuna parentesi quadra: gli operandi sono due registri (es. `add eax, ebx`) |

Guardando i byte esatti prodotti da NASM sulle due righe del tuo `.add_state`:

```text
mov eax, [rsp + rcx*4]        ->  8B  04  8C          (3 byte)
add [rsp + 64 + rcx*4], eax   ->  01  44  8C  40      (4 byte)

```

| Byte | `mov eax, [rsp + rcx*4]` | `add [rsp + 64 + rcx*4], eax` |
| --- | --- | --- |
| **1° (Opcode)** | `8B` = `mov r32, [mem]` | `01` = `add [mem], r32` |
| **2° (`ModR/M`)** | `04` = `00 000 100` → **`mod=00`** (nessun disp), `reg=eax`, `r/m=100` ("leggi il byte SIB") | `44` = `01 000 100` → **`mod=01`** (segue `disp8`), `reg=eax`, `r/m=100` ("leggi il byte SIB") |
| **3° (`SIB`)** | `8C` = `10 001 100` → `scale=4`, `index=rcx`, `base=rsp` | `8C` = `10 001 100` → `scale=4`, `index=rcx`, `base=rsp` |
| **4° (`disp8`)** | *(assente)* | `40` = **`64`** in esadecimale |

*(Il codice `r/m = 100` in binario non indica `rsp` direttamente: in x86 funge da bandierina che dice "c'è un byte SIB subito dopo". È il motivo per cui qualsiasi accesso tramite `rsp` porta sempre con sé il byte SIB).*

---

### 3. `REX.W`

Anche quando scrivi `bits 64`, su x86-64 la dimensione **predefinita** degli operandi resta **32 bit** (`eax`, `ecx`, ecc.), per retrocompatibilità col vecchio x86.

Quando AMD ha esteso l'architettura a 64 bit (aggiungendo anche i registri `r8`–`r15`), ha dovuto trovare un modo per segnalare *"qui lavora a 64 bit"* o *"qui usa `r8`–`r15`"* senza buttare via tutti i vecchi opcode. Ha preso i byte da **`0x40` a `0x4F`** e li ha usati come byte di prefisso opzionale chiamato **`REX`** (*Register EXtension*), messo **prima** dell'opcode vero e proprio:

```text
Byte REX:  0 1 0 0  |  W  |  R  |  X  |  B
           (fisso)    bit3  bit2  bit1  bit0

```

* **`W`** (*Wide*, peso `8`): **`1` = usa operandi a 64 bit** (`rax`, `rcx`, `r14`...); `0` = lascia il default a 32 bit (`eax`, `ecx`).
* **`R`, `X`, `B`**: ciascuno è il **4° bit extra** che permette ai campi da 3 bit (`reg`, `index`, `base`/`r/m`) di arrivare fino a `r8`–`r15` invece di fermarsi ai primi 8 registri (`0..7`).

Quando il prefisso `REX` ha il bit `W = 1`, nei manuali Intel/AMD e negli assemblatori viene chiamato **`REX.W`** — e il caso più comune è il byte **`0x48`** (`0100 1000`).

Esempi diretti dal tuo stub:

| Istruzione | Byte macchina | Dimensione | Cosa fa il prefisso `REX` |
| --- | --- | --- | --- |
| `xor ecx, ecx` | `31 C9` | **2 B** | Nessuno (default 32 bit, ma azzera gratis anche i 32 bit alti di `rcx`) |
| `xor rcx, rcx` | **`48`** `31 C9` | **3 B** | `0x48` (`REX.W`): forza 64 bit, 1 byte sprecato |
| `mov eax, 1` | `B8 01 00 00 00` | **5 B** | Nessuno (stesso risultato di `rax = 1`) |
| `mov rax, strict dword 1` | **`48`** `C7 C0 01 00 00 00` | **7 B** | `0x48` (`REX.W`) + opcode diverso (`C7`), 2 byte in più |
| `add r14, rcx` | **`49`** `01 CE` | **3 B** | `0x49` (`0100 1001`) = **`W=1`** (64 bit) + **`B=1`** (perché `r14` è oltre i primi 8 registri) |

In breve: `REX.W` è solo il byte **`0x48`** (o `0x49`–`0x4F` se tocchi anche `r8`–`r15`) attaccato davanti all'istruzione per dire alla CPU *"non usare i soliti 32 bit, usa 64 bit"*. Quando usi la forma a 32 bit su registri classici (`eax`, `ecx`, `edx`, `ebp`, `edi`), quel byte sparisce.