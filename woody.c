#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <elf.h> // per accedere ai tipi delle struct contenute nelle Tables
#include <stdio.h>
#include "stub.h" // header generato dal xxd -i sul sorgente assembly dello stub
#include <stdint.h>
#include <errno.h> // necessario per distinguere errno == EINTR nei loop su read/write

void ft_chacha20_xor(uint8_t *buf, size_t len, const uint8_t key[32],
                     const uint8_t nonce[12]);

int ft_memcmp(void *m1, void *m2, int n)
{
    if (!m1 || !m2)
        return -1;
    unsigned char *mem1 = (unsigned char *)m1; // casto i void * ad unsigned char per poterli dereferenziare una volta assegnatogli un tipo(non si puo' dereferenziare
    // un void* perche' il compilatore non conosce la dimensione del tipo che dovrebbe leggere)
    unsigned char *mem2 = (unsigned char *)m2;
    int i = 0;
    while ((i < n) && mem1[i] == mem2[i])
        i++;
    if (i == n)
        return 0;             // buffer di memoria uguali per n bytes
    return mem1[i] - mem2[i]; // diversi,ritorno diff
}

int h_parser(Elf64_Ehdr *header) // verifica la conformita' dell'header agli standard ABI System V
{
    unsigned char magic[4] = {127, 'E', 'L', 'F'}; // magic number,primi 4 bytes dell'header di un file ELF

    if (header->e_phentsize != sizeof(Elf64_Phdr) || header->e_phnum == 0) // verifico che la dimensione delle entry della phtable sia pari a 56bytes e che ci sia almeno un segmento
        return 0;
    if (ft_memcmp(header->e_ident, magic, 4)) // verifico che il magic number sia presente
        return 0;
    if ((header->e_ident[4] != ELFCLASS64 || header->e_ident[5] != ELFDATA2LSB)) // verifico che sia un eseguibile per sistemi a 64bit con little endianess(lsb con indirizzi < di msb)
        return 0;
    if (header->e_type != ET_EXEC && header->e_type != ET_DYN) // verifico che sia un binario non PIE(ET_EXEC, base = 0) o PIE/shared object(ET_DYN, base scelto dal kernel)
        return 0;
    if (header->e_machine != EM_X86_64) // verifico che sia un eseguibile per architettura x86-64
        return 0;
    return 1; // header validato
}

int p_parser(Elf64_Phdr *ptable, int segments, off_t end, Elf64_Phdr **exec_phdr) // isola il solo segmento pt_load eseguibile RX
{
    for (int i = 0; i < segments; i++) // itero su tutti i segmenti della Program Table
    {
        if (ptable[i].p_offset > (size_t)end || ptable[i].p_filesz > (size_t)end - ptable[i].p_offset) // verifiche basilari per cercare un segmento evidentemente malformato
            return 0;
        if (ptable[i].p_type == PT_LOAD && (ptable[i].p_flags & PF_X))
        {
            *exec_phdr = &ptable[i]; // salvo il puntatore al segmento ptload eseguibile,l'unico che verra' mappato in memoria dal kernel con permessi di esecuzione,e quindi adatto ad ospitare lo stub
            return 1;                // la ricerca ha avuto successo
        }
    }
    return 0; // la ricerca e' fallita
}

off_t min(off_t a, off_t b) // ricerca branchless dell'offset minimo
{
    return b ^ ((a ^ b) & -(a < b));
}

void *ft_memcpy(void *dst, const void *src, size_t n)
{

    if (!dst && !src)
        return (NULL);
    size_t i = 0;
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (i < n)
    {
        d[i] = s[i];
        i++;
    }
    return (dst);
}

int main(int c, char **v)
{
    if (c != 2) // l'eseguibile accettera' un solo argomento,cioe' il binario in cui iniettare lo stub
        return 1;
    int fd = open(v[1], O_RDONLY); // apro il file con permessi di sola lettura perche' iniettero' lo stub sulla copia privata creata in ram senza alterare l'eseguibile su disco
    if (fd < 0)
        return 1;
    off_t end = lseek(fd, 0, SEEK_END);               // non posso usare fstat perche' non consentita da subject,quindi calcolo la size del file sul disco usando lseek da un offset 0 a EOF
    if (end == -1 || end < (off_t)sizeof(Elf64_Ehdr)) // il cast di size ad off_t e' necessario perche' off_t e' un signed int 64,mentre sizeof restituisce sempre un unsigned int 64bit
    {                                                 // se la size del file e' inferiore a 64 bytes,non puo' essere per certo un elf valido,perche' non avrebbe lo spazio nemmeno per il solo header elf
        close(fd);
        return 1;
    }
    // PRIMA POSSIBILITA', mappo in file in ram solo con MAP PRIVATE,ma questo mi esponde ai bug di self overwriting
    // void *mapped = mmap(NULL, (size_t)end, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0); // mappo il file in ram con permessi RW e modifiche private(cioe' limitate alla ram,senza alcuna modifica all'eseguibile sul disco)
    // Non posso usare MAP_SHARED sul file sorgente perché il subject vieta di modificare l'eseguibile originale passato come argomento v[1]: e' quindi mandatorio creare un nuovo eseguibile woody
    // PROBLEMA:
    // Se come edge case provassi a passare woody modificato come argomento del packer(./woody_woodpacker woody,o un symlink/hardlink che punta allo stesso file)
    // se facessi mmap(NULL, end, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0),  mmap non copia il file in RAM: dice solo al kernel "questo intervallo di indirizzi virtuali corrisponde a quel file (inode) su disco".
    // Le pagine fisiche vengono lette dal disco una alla volta solo la prima volta che le modifico (demand paging).
    // Da lì in poi, per ogni pagina da 4 KiB del file woody, la sua sorte si divide in due casi:
    // - pagine che ho gia modificato (header ELF, PT_LOAD eseguibile cifrato, codecave dello stub): grazie a MAP_PRIVATE, al primo accesso in scrittura il kernel ha fatto Copy-on-Write (CoW) e ha creato una copia privata
    // in RAM anonima,copia che sopravvive
    // - pagine mai scritte (es. .rodata, .data, tabelle sezioni, coda del file dopo lo stub): restano ancora agganciate alla page cache di quell'inode sul disco

    // Quando arrivo a:  int output = open("woody", O_CREAT | O_WRONLY | O_TRUNC, 0755);
    // Il flag O_TRUNC azzera istantaneamente a 0 byte quell'inode mentre mapped ci è ancora appoggiato sopra. Subito dopo entra il ciclo write(output, mapped + total, ...): appena il kernel (dentro copy_from_user) prova a
    // leggere una delle pagine mai scritte — quindi ancora legata a un file che ora è lungo 0 byte — scatta un page fault non risolvibile. In user-space significa SIGBUS; dentro la syscall write(), Linux lo intercetta con
    // l'exception table e fa fallire la write() con -1 e errno = EFAULT. Il packer esce con errore e mi ritrovo woody troncato o corrotto.

    // ALTERNATIVA PIU' ROBUSTA:
    // alloco memoria virtuale anonima slegata da qualsiasi file su disco (MAP_ANONYMOUS, fd = -1).
    // NON mappo direttamente fd con MAP_PRIVATE per evitare il bug di self-overwrite quando v[1] e' il file "woody" stesso
    // (via "woody", "./woody", path relativo/assoluto, symlink o hardlink): con demand paging le pagine mai scritte resterebbero
    // backed dall'inode sul disco, e quando piu' sotto open("woody", O_TRUNC) azzera l'inode, write() fallirebbe con EFAULT
    // lasciando woody distrutto. Caricando subito tutto il file in RAM anonima e chiudendo fd, la copia di lavoro e' del tutto
    // indipendente dall'inode sorgente.
    void *mapped = mmap(NULL, (size_t)end, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) // mapping fallito
    {
        close(fd);
        return 1;
    }
    // la lseek(fd, 0, SEEK_END) precedente ha spostato l'offset del file descriptor a EOF: senza riavvolgerlo a 0, la read() restituirebbe immediatamente 0 byte
    if (lseek(fd, 0, SEEK_SET) == -1)
    {
        munmap(mapped, (size_t)end);
        close(fd);
        return 1;
    }
    size_t total_in = 0;
    while (total_in < (size_t)end) // read() puo' restituire meno byte del richiesto (es. segnali o limite 0x7ffff000 per call su Linux)
    {
        ssize_t n = read(fd, (unsigned char *)mapped + total_in, (size_t)end - total_in);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            munmap(mapped, (size_t)end);
            close(fd);
            return 1;
        }
        if (n == 0) // EOF inatteso: il file si e' accorciato tra lseek e read
        {
            munmap(mapped, (size_t)end);
            close(fd);
            return 1;
        }
        total_in += (size_t)n;
    }
    close(fd); // da qui in poi nessun legame col file sorgente: anche un eventuale O_TRUNC su quello stesso inode e' innocuo

    Elf64_Ehdr *header = (Elf64_Ehdr *)mapped;
    if (!h_parser(header)) // parsing header fallito
    {
        munmap(mapped, (size_t)end);
        return 1;
    }
    /// controllo preliminare sulla program table: intercetta e_phoff sovrapposto all'header (< 64), oltre EOF o con dimensione eccedente EOF
    if (header->e_phoff < sizeof(Elf64_Ehdr) || header->e_phoff > (size_t)end || (header->e_phnum * sizeof(Elf64_Phdr)) > (size_t)end - header->e_phoff)
    {
        munmap(mapped, (size_t)end);
        return 1;
    }
    unsigned char *cast = (unsigned char *)mapped + header->e_phoff; // casto ad unsigned char* l'indirizzo dell'header spostato in avanti dell'offset della ph table
    // l'offset e' necessario per fare aritmetica dei puntatori,che devo fare a byte level,cosa non possibile con un puntatore ad una struttura Elf64_ehdr,dove ogni spostamento avverrebbe a colpi di 64 bytes alla volta
    Elf64_Phdr *ph_table_start = (Elf64_Phdr *)cast;                 // ricasto a elf64phdr l'indirizzo appena spostato,che sara' l'indirizzo di dove finisce l'header e inizia la phtable
    Elf64_Phdr *exec_phdr;                                           // indirizzo dell'unico segmento Pt_LOAD eseguibile
    if (!p_parser(ph_table_start, header->e_phnum, end, &exec_phdr)) // ricerca del pt_load eseguibile fallita
    {
        munmap(mapped, (size_t)end);
        return 1;
    }

    off_t pt_load_end = exec_phdr->p_offset + exec_phdr->p_filesz; // calcolo l'offset della fine del segmento pt_load eseguibile

    // calcolo l'offset della pagina in cui il segmento pt_load eseguibile e' mappato
    // il kernel mappa i segmenti pt_load allineando gli indirizzi a multipli di 4096
    // dal momento che le dimensioni delle pagine sono generalmente 4096 bytes(2 ^ 12),un offset o indirizzo perfettamente allineato deve avere i 12 bit LSB impostati a zero
    // il NOT bitwise di 4095 accende tutti i bit dopo il 12esimo,lasciando i 12 bit lsb impostati a 0
    // fare l'AND bitwise con ~4095 significa in sostanza azzerare i 12 bit piu' bassi di un qualsiasi numero
    // questa operazione in sostanza arrotonda per difetto al multiplo di 4096 piu' vicino
    // ma io ho bisogno di arrotondare per eccesso,cioe' ho bisogno del termine della pagina,per cui aggiungo 4095 prima di applicare la maschera

    // perche' posso usare l'offset del pt_load calcolato sul file sul disco come punto di partenza da cui trovare la fine del segmento in RAM?
    // perche' nei sistemi UNIX X86/64 il kernel impone un vincolo rigido allo standard ELF : p_vaddr % 4096 == p_offset % 4096 ,
    // ovvero la granularita' dell'allineamento deve essere uguale sul disco e in memoria,per cui il segmento ha lo stesso identico offset interno
    // alla pagina sia sul disco che quando mappato da mmap in memoria virtuale
    off_t page_boundary = (pt_load_end + 4095) & ~4095; // calcolo l'offset della pagina in cui il segmento pt_load eseguibile e' mappato

    size_t codecave_size = (size_t)min(page_boundary, end) - pt_load_end; // il zero padding si estende dalla fine del segmento pt_load fino al prossimo limite di pagina
    // ma il problema e' che il segmento pt_load eseguibile RX non e' l'unico ad essere caricato in memoria al momento dell'esecuzione dell'eseguibile,ma vengono caricati tutti gli altri pt_load dotati di permessi diversi
    // Dopo la fine del segmento eseguibile(pt_load_end) possono dunque succedere due cose sul file sul fisco:
    // 1) CASO NORMALE : il file sul disco non finisce a pt_load_end,quindi quando il segmento pt_load eseguibile viene mappato in ram,tra la sua end e la fine della pagina
    // in cui solo lui e' mappato,il linker lascia lo zero padding affinche' i segmenti pt_load successivi possano iniziare con la pagina gia' allineata a multipli di 4096 bytes.
    // in sintesi pt_load_end < page_boundary < EOF
    // 2) EDGE CASE : il pt_load eseguibile e' l'ultimo segmento del file, quindi pt_load_end < EOF < page_boundary; quando il kernel carica l'eseguibile per eseguirlo
    // allochera' comunque fino a page_boundary,riempendo con zeri l'intervallo tra EOF e boundary. Ma il mio packer ha mappato solo i bytes fino a EOF(end) e riscrivera' nel nuovo eseguibile
    // solo end bytes. Tutto quello che sta dopo end non puo' essere toccato in mmap (darebbe SIGBUS) e sopratutto non deve esistere nel nuovo binario woody.
    // Calcolare il min tra il boundary e l'EOF serve nel caso in cui EOF < page_boundary(come in molti binari stripped privi di section header table,dove il segmento eseguibile
    // termina esattamente a EOF,cioe' end),caso in cui,visto che mmap mappa un oggetto lungo end bytes,se provassi a leggere o scrivere oltre end il kernel finirebbe per uccidere il processo
    // con SIGBUS;il calcolo di min garantisce che codecave size corrisponda esattamente ai bytes che esistono fisicamente nel file mappato

    if (stub_len < 32 || codecave_size < stub_len) // DAN FALLBACK
    {
        munmap(mapped, (size_t)end);
        return 1;
    }

    // valido e_entry PRIMA di modificare mapped e senza sommare p_vaddr + p_filesz (previene overflow su uint64_t);
    // il secondo controllo impedisce anche overflow nel calcolo di stub_vaddr
    if (header->e_entry < exec_phdr->p_vaddr || exec_phdr->p_filesz > UINT64_MAX - exec_phdr->p_vaddr || header->e_entry - exec_phdr->p_vaddr >= exec_phdr->p_filesz)
    {
        munmap(mapped, (size_t)end);
        return 1;
    }

    // vaddr relativo al base (load_bias) in ET_DYN, assoluto in ET_EXEC
    uint64_t stub_vaddr = exec_phdr->p_vaddr + exec_phdr->p_filesz; // l'indirizzo assoluto a cui devo iniettare lo stub corrisponde esattamente alla fine del segmento pt_load eseguibile

    int64_t oep_delta = (int64_t)(header->e_entry - stub_vaddr); // la distanza,ovviamente negativa,tra l'OEP originale e il punto di iniezione dello stub

    // calcolo di crypt_offset = max(exec_phdr->p_offset, headers_end, code_page) per non cifrare ELF header, PHT, .interp/.dynsym:
    // 1) BINARIO MODERNO (--rosegment, default GCC): exec_phdr->p_offset == 0x1000 == code_page -> cifro tutto il PT_LOAD R-X fino allo stub
    // 2) BINARIO DINAMICO LEGACY (-Wl,--no-rosegment): exec_phdr->p_offset == 0x0, ma con -z separate-code (default binutils >= 2.31)
    //    la pagina 0 contiene header/.interp/.dynsym/.rela.* e il codice inizia a code_page (0x1000). Limite noto: senza -z separate-code,
    //    .interp/.dynsym e _start convivono nella pagina 0, code_page torna 0, vince headers_end e ld-linux crasha prima dello stub.
    // 3) BINARIO MINIMALISTA ASSEMBLY PURO (1 PT_LOAD R-X a 0x0 senza libc): code_page == 0, vince headers_end proteggendo header e PHT.

    // Adesso che il packer deve criptare il segmento PT_LOAD eseguibile caricato in ram,perche' non posso usare direttamente exec_phdr->p_offset e exec_phdr->p_filesz per delimitare l'operazione di criptazione?
    // Nei binari moderni compilati con --rosegment (default su GCC recente), il segmento PT_LOAD eseguibile (PF_R | PF_X) inizia a p_offset = 0x1000: in quel caso crypt_offset coincide davvero con exec_phdr->p_offset.
    // Tuttavia, nei binari dinamici compilati con -Wl,--no-rosegment, nei binari più vecchi o con linker script custom , il primo PT_LOAD eseguibile ha p_offset = 0x0 perché ingloba anche l'ELF Header e la Program Header Table.
    // Quando lancio l'eseguibile woody modificato,il kernel legge Elf64_Ehdr e Elf64_Phdr dal disco prima di mappare la RAM e prima di eseguire lo stub.
    // Se cifrassi a partire da exec_phdr->p_offset (0x0), distruggerei il magic number \x7fELF e i descrittori dei segmenti su disco: il kernel rifiuterebbe l'esecuzione all'istante con Exec format error (ENOEXEC).
    // crypt_offset serve a garantire che l'inizio della cifratura non invada mai i primi `e_phoff + e_phnum * sizeof(Elf64_Phdr)` byte del file,somma che io chiamero' headers_end e che corrisponde alla somma
    // dell'offset della phtable(cioe' dove finisce l'header e inizia la phtable) + dimensione della program header table(che corrisponde alla size di ogni segmento della phtable(56 bytes) * il numero di segmenti)

    size_t headers_end = header->e_phoff + (header->e_phnum * sizeof(Elf64_Phdr)); // offset header + somma della size di tutti i segmenti della phtable

    // entry_offset e code_page servono a trovare dove inizia davvero il codice eseguibile sul file senza usare la Section Header Table (che in un binario sottoposto a strip può essere completamente assente). L'unico riferimento garantito al
    // codice in qualsiasi ELF valido è l'OEP header->e_entry (l'indirizzo virtuale in RAM di _start), un virtual address assoluto: se gli sottraggo il vaddr del ptload eseguibile,anche lui un indirizzo assoluto,ottengo la posizione relativa dell'OEP
    // rispetto all' ptload eseguibile; se a quella differenza sommo l'offset del exec-phdr ottengo come risultato l'offset relativo dell'entry point.
    // In ogni segmento PT_LOAD la distanza dall'inizio del segmento e' identica su disco e in ram : e_entry - p_vaddr = entry_offset - p_offset. Da qui si ricava facilmente la formula:
    off_t entry_offset = (off_t)exec_phdr->p_offset + (off_t)(header->e_entry - exec_phdr->p_vaddr);
    // code_page risale dall' entrypoint _start,che sta SEMPRE all'interno della pagina mappata dal segmento ptload eseguibile,
    // all'inizio della pagina da 4096 bytes che contiene l'OEP. Ma l'OEP non e' il primo byte di quella pagina: prima in genere ci sono .init e .plt.
    off_t code_page = entry_offset & ~4095;
    // Il valore dell'offset dell'entry point viene arrotondato per difetto al multiplo di 4096 predecente,cioe' gli vengono azzerrati gli ultimi 12 bit
    // Perche' faccio tutto questo? Perche' posso trovarmi di fronte a 3 evenienze diverse:
    // 1) BINARIO MODERNO STANDARD(--rosegment, default su GCC): il linker separa i metadati read-only(che confluiranno nel primo PT_LOAD R--), che finisce in ram mappato nella prima pagina,a partire dall'indirizzo relativo 0x0000,dal
    // codice eseguibile(secondo PT_LOAD R-X, offset 0x1000). Quindi in questo caso exec_phdr->offset == 0x1000 == crypt_offset. Il segmento ptload eseguibile e' parte della pagina eseguibile mappata in ram,che contiene
    // anche l'entry point,quindi l'offset del segmento e' sicuramente > di headers_end e la code_page dell'OEP e' 0x1000,la stessa del ptload eseguibile. exec_phdr->offset parte gia' dalla pagina eseguibile mappata in ram,quindi cifro l'intero segmento R-X dal primo byte fino
    // all'inizio dello stub
    // 2) BINARIO DINAMICO LEGACY(-Wl,--no-rosegment): il PT_LOAD eseguibile ha offset = 0x0(exec_phdr->offset = 0) perche' ingloba anche l'ELF header e la Program Header Table.Quando avvio un eseguibile dinamico, il kernel non salta subito all' e_entry, ma passa prima il controllo a ld-linux-x86-64.so.2 (il dynamic linker,
    // il cui percorso e' indicato nel segmento PT_INTERP,che si trova subito dopo headers_end), che a sua volta legge il segmento PT_DYNAMIC, .dynsym e .rela.dyn(anche essi nella pagina prima di 0x1000) per caricare libc.so.6 e risolvere i simboli. Il linker fonde header ELF,segmenti .interp,.dynsym,.rela.* e
    // infine codice .text in un unico PT_LOAD R-X che parte da 0x0 e si estende su piu' pagine: il linker moderno in questi casi mantiene comunque le flag -z separate-code,che inserisce un allineamento a 4096 prima di .init per non far convivere metadati e istruzioni eseguibili nella stessa pagina fisica.
    // E' dunque mappato in memoria un UNICO segmento PT_LOAD,che pero' nella prima pagina mappa ELF HEADER + PHDR + .interp + .dynsym + .rela.dyn,quindi solo metadadati leggibili e tabelle dinamiche,e nella seconda pagina tutto il codice eseguibile(.init + .plt + .text(a partire da _start) + .fini).
    // In questo caso se partissi a criptare dal exec_phdr->offset come nel caso precedente distruggerei l'header ELF e i descrittori dei segmenti sul disco: il kernel rifiuterebbe l'esecuzione all'istante con Exec format error (ENOEXEC). Se invece
    // partissi da headers_end distruggerei le sezioni .interp ,.dynsym e rela.dyn(letti dal kernel e da ld.so PRIMA dello stub) che il linker statico ha piazzato proprio tra headers_end e code_page: il linker dinamico andrebbe in SIGSEGV prima ancora che lo stub venga eseguito.
    // In questo caso la cifratura parte da code_page saltando l'intera prima pagina dei metadati.
    // 3) BINARIO MINIMALISTA ASSEMBLY PURO(es. nasm + ld senza libc né allineamento a 4096 ne' linker dinamico): un eseguibile raw con 1 solo PT_LOAD R-X a p_offset = 0x0, 1 solo Program Header (headers_end = 64 + 56 = 0x78) e _start piazzato subito dopo a entry_offset . Header,metadati e codice eseguibile finiscono tutti mappati nella stessa pagina,
    // quindi per code_page, essendo minore di 4096, l'arrotondamento per difetto torna a 0. Qui non ci sono sezioni .interp o .dynsym da proteggere, ma partire da code_page farebbe un danno: cifrerei in sostanza l'intero eseguibile.Vince headers_end: impedisce a code_page di sovrascrivere Elf64_Ehdr e Elf64_Phdr.
    // IN SINTESI questi due if selezionano semplicemente il massimo tra { exec_phdr->p_offset, headers_end, code_page } per proteggere sempre ciò che sta prima del codice eseguibile in tutti e tre i layout ELF possibili.
    off_t crypt_offset = exec_phdr->p_offset;
    if ((off_t)headers_end > crypt_offset)
        crypt_offset = (off_t)headers_end;
    if (code_page > crypt_offset)
        crypt_offset = code_page;

    // adesso che ho stabilito quale e' l'offset dal quale devo partire per cifrare,posso calcolare la lunghezza del segmento da cifrare
    if (pt_load_end < crypt_offset) // questo controllo serve ad evitare un underflow su size_t se mi passano un ELF malformato in cui il ptload eseguibile dichiara una dimensione
    // piu' piccola degli header stessi
    {
        munmap(mapped, (size_t)end);
        return 1;
    }

    // crypt offset e' l'offset del primo byte sicuro del segmento eseguibile da cui si puo' iniziare a cifrare senza corrompere altro codice non eseguibile
    // pt_load_end e' l'offset di dove finisce l'unico ptload eseguibile,che corrisponde in genere anche all'offset di dove iniziamo a copiare lo stub nella codecave
    // quindi la lunghezza del segmento da criptare sara' pari alla differenza tra questi due offset,cosi' da non cifrare codice/metadati non eseguibili e al tempo stesso non cifrare lo stub stesso,che deve rimanere in chiaro
    size_t crypt_len = (size_t)(pt_load_end - crypt_offset);

    uint64_t crypt_vaddr = exec_phdr->p_vaddr + (uint64_t)(crypt_offset - (off_t)exec_phdr->p_offset); // virtual address del punto di inizio della criptazione

    int64_t crypt_delta = (int64_t)(crypt_vaddr - stub_vaddr); // delta runtime tra vaddr di inizio della encryption e vaddr di stub injection

    uint8_t key[32];         // spazio per i 32 bytes della chiave,cioe' 8 word da 4 bytes ciascuna
    uint8_t nonce[12] = {0}; // 3 word per il nonce,cioe' 12 bytes che in questo caso,non riusando il keystream su eseguibili riversi,sara' riempito da zeri
    int urand_fd;

    urand_fd = open("/dev/urandom", O_RDONLY); // apertura di /dev/urandom in sola lettura:
    if (urand_fd < 0)
    {
        // se open fallisce (es. esaurimento file descriptor EMFILE/ENFILE o
        // ambiente chroot/container privo di /dev), interrompo subito per evitare
        // di cifrare il binario con byte spazzatura non inizializzati dello stack.
        munmap(mapped, (size_t)end);
        return 1;
    }

    // estrazione atomica dei 32 byte (256 bit) di chiave per ChaCha20.
    // il kernel Linux gia' garantisce by design che letture da /dev/urandom fino a 256 byte
    // siano atomiche e non interrompibili da segnali (EINTR); verifico comunque
    // che siano stati letti tutti e 32 i byte richiesti per sicurezza estrema

    // a differenza di getrandom(2), che garantisce per documentazione atomica e assenza di EINTR fino a 256 byte,
    // read(2) su /dev/urandom non offre formalmente la stessa garanzia POSIX: ciclo finche' non accumulo esattamente 32 byte
    size_t key_read = 0;
    while (key_read < sizeof(key))
    {
        ssize_t n = read(urand_fd, key + key_read, sizeof(key) - key_read);
        if (n < 0)
        {
            if (errno == EINTR)
                continue;
            close(urand_fd);
            munmap(mapped, (size_t)end);
            return 1;
        }
        if (n == 0)
        {
            close(urand_fd);
            munmap(mapped, (size_t)end);
            return 1;
        }
        key_read += (size_t)n;
    }
    close(urand_fd); // chiudo subito il fd appena estratta la chiave: nessun rischio di leak nei rami d'errore successivi

    unsigned char *cave_ptr = (unsigned char *)mapped + pt_load_end; // per eseguire la copia dallo stub.h all'inizio della codecave ho bisogno di procedere byte level,da qui il cast ad unsigned char

    ft_memcpy(cave_ptr, stub, stub_len); // stub injection

    // Lo stub (stub.s) viene compilato una sola volta quando compilo il packer (nasm -f bin) e trasformato in un array statico C (stub.h). Però valori come oep_delta, crypt_delta, crypt_len e la key casuale
    // non esistono ancora quando compilo il packer: li scopro solo a runtime quando analizzo il binario target. Il placeholder serve quindi a prenotare degli slot vuoti dentro l'array di byte dello stub da riempire a runtime.

    uint64_t magic_oep = 0xAAAAAAAAAAAAAAAAULL; // vado alla ricerca del placeholder che ho piazzato nello stub.s e che ho appena copiato nell'eseguibile in ram
    uint64_t magic_delta = 0xBBBBBBBBBBBBBBBBULL;
    uint64_t magic_len = 0xCCCCCCCCCCCCCCCCULL;
    uint8_t magic_key[32];
    // in fondo allo stub.s ho riservato un segnaposto da 32bytes inizializzati a 0xDD
    // a runtime il packer riempie l'array magic key con la stessa sequenza di bytes,in maniera tale
    // che dopo possa avviare un memcmp per identificare quella sequenza nello stub iniettato e sovrascriverlo
    // con la key estratta da urandom
    int k = 0;
    while (k < 32)
        magic_key[k++] = 0xDD;
    size_t i = 0;
    int found_oep = 0; // // uso 4 flags per garantirmi di fare break solo quando patchati tutti e 4 i magic numbers
    int found_delta = 0;
    int found_len = 0;
    int found_key = 0;

    // scansiono byte level lo stub iniettato in cave_ptr per patchare i
    // placeholder a runtime. Il limite stub_len - sizeof(uint64_t) impedisce
    // letture oltre la fine dello stub durante il confronto dei placeholders a 64 bit
    // scansione unica byte-level dei 4 placeholder; avanzando i della dimensione del blocco appena sovrascritto
    // evito di riscansionare i byte random/delta appena iniettati. Il limite stub_len - sizeof(uint64_t) e quello interno
    // stub_len - 32 sono entrambi esenti da underflow grazie al check iniziale stub_len < 32
    while (i <= (size_t)stub_len - sizeof(uint64_t) && !(found_oep && found_delta && found_len && found_key))
    {
        if (!found_oep && !ft_memcmp(cave_ptr + i, &magic_oep, sizeof(uint64_t))) // Scorro lo stub appena copiato nel codecave byte per byte alla ricerca degli 8 bytes sentinella
        {
            ft_memcpy(cave_ptr + i, &oep_delta, sizeof(int64_t)); // sostituisco il placeholder con l'oep delta,cioe' la distanza relativa a 64bit che lo stub sommera'
                                                                  // a runtime al proprio vaddr base per ricavare l'oep originale
            found_oep = 1;
            i += sizeof(uint64_t);
            continue;
        }
        if (!found_delta && !ft_memcmp(cave_ptr + i, &magic_delta, sizeof(uint64_t)))
        {
            ft_memcpy(cave_ptr + i, &crypt_delta, sizeof(int64_t));
            found_delta = 1;
            i += sizeof(uint64_t);
            continue;
        }
        if (!found_len && !ft_memcmp(cave_ptr + i, &magic_len, sizeof(uint64_t)))
        {
            ft_memcpy(cave_ptr + i, &crypt_len, sizeof(uint64_t));
            found_len = 1;
            i += sizeof(uint64_t);
            continue;
        }
        // border guard a 32 byte prima di confrontare magic_key per non
        // sforare oltre stub_len; al match sovrascrivo i 32 byte 0xDD con key.
        if (!found_key && i <= (size_t)stub_len - 32 && !ft_memcmp(cave_ptr + i, magic_key, 32))
        {
            ft_memcpy(cave_ptr + i, key, 32);
            found_key = 1;
            i += 32;
            continue;
        }
        i++;
    }

    if (!(found_oep && found_delta && found_len && found_key))
    {
        volatile uint8_t *vkey = (volatile uint8_t *)key;
        k = 0;
        while (k < 32)
            vkey[k++] = 0;
        munmap(mapped, (size_t)end);
        return 1;
    }

    // applico le modifiche ai metadati ELF solo dopo che iniezione e patching dei 4 placeholder hanno avuto successo
    // perche' modifico anche filesz se l'iniezione dello stub e' avvenuta solo nella memoria ram mappata da mmap?
    // perche' io devo creare un NUOVO eseguibile,woody,dove lo stub fisicamente si trova anche sul disco al posto di alcuni degli zeri di padding
    // quando lancero' woody ,il kernel lo carichera' dal disco in ram leggendo l'header elf: filesz dira' al kernel quanti bytes leggere dal disco e copiare
    // in ram,mentre memsz dira' quanta memoria riservare a quel segmento. Se aumentassi solo memsz lasciando filesz invariato,il kernel ignorerebbe i bytes dello
    // stub salvati nella codecave,e,trovando memsz > filesz,riempirebbe automaticaente la differenza con degli 0 di padding(e' lo stesso meccanismo con cui nasce la sezione .bss),
    // annullando di fatto i miei tentativi di stub injection
    exec_phdr->p_filesz += stub_len;
    exec_phdr->p_memsz += stub_len;
    // visto che lo stub dovra' decifrare in RAM i byte del segmento eseguibile (R-X), devo aggiungergli i permessi di scrittura per permettere che cio' avvenga,
    // il kernel genererebbe SIGSEGV in caso contrario
    exec_phdr->p_flags |= PF_W; // necessario per consentire allo stub lo XOR in-place senza SIGSEGV

    // nuovo entry point: il vecchio entrypoint NON corrisponde al primo byte dell'eseguibile,che fa parte dell'header elf
    // e non e' eseguibile; l'OEP e' l'indirizzo virtuale della funzione _start dell'ambiente di bootstrap della libc che inizializza l'ambiente e poi chiama main
    // quando lancero' il nuovo eseguibile woody il kernel carichera' il programma ad un indirizzo base random e fara' partire l'instruction pointer da base + stub_vaddr
    // Ma terminata l'esecuzione dello stub(che stampa su stdout) la cpu dovra' proseguire col programma originale,ma avendo modificato l'entry point dell'eseguibile sul disco non puo'
    // piu' ricavarlo dall'header elf,per cui l'unico modo e' che il packer abbia salvato nello stub stesso quale e' l'offset tra lo stub_vaddr e l'OEP(lo _start della libc),cioe' l'oep_delta

    header->e_entry = stub_vaddr;

    // placeholders da individuare e sovrascrivere nello stub appena copiato nel codecave (cave_ptr).
    // poiche' stub.s viene assemblato staticamente a compile-time (nasm -f bin),
    // non puo' conoscere in anticipo i parametri specifici del binario target:
    // - magic_delta (0xBBBBBBBBBBBBBBBB, 8 byte): verra' sostituito con crypt_delta
    //   (int64_t), ovvero la distanza firmata tra crypt_vaddr e stub_vaddr. A
    //   runtime lo stub la sommera' al proprio indirizzo effettivo (lea r14, [rel _start])
    //   per localizzare in RAM i byte cifrati in modo totalmente ASLR-safe.
    // - magic_len (0xCCCCCCCCCCCCCCCC, 8 byte): verra' sostituito con crypt_len
    //   (uint64_t), comunicando allo stub quanti byte decifrare prima del salto all'OEP.
    // - magic_key (32 byte impostati a 0xDD): corrisponde allo slot riservato in
    //   fondo allo stub (key: times 32 db 0xDD), in cui vengono iniettati i 32 byte
    //   della chiave segreta appena estratta da /dev/urandom

    printf("key_value: ");
    k = 0;
    while (k < 32) // printo i 32 bytes della chiave
    {
        printf("%02X", key[k]);
        k++;
    }
    printf("\n");
    // la funzione e' stata gia' wrappata per usare 0 come counter
    ft_chacha20_xor((uint8_t *)mapped + crypt_offset, crypt_len, key, nonce);

    volatile uint8_t *vkey = (volatile uint8_t *)key; // zeroizzazione della key
    k = 0;
    while (k < 32)
        vkey[k++] = 0;

    int output = open("woody", O_CREAT | O_WRONLY | O_TRUNC, 0755); // creo l'eseguibile woody con permessi rwxr-xr-x
    if (output < 0)
    {
        munmap(mapped, (size_t)end);
        return 1;
    }
    // POSIX non garantisce che una sola chiamata di write scriva l'intero file in un sol colpo
    // un loop che accumula fino ad end e' il SOTA per garantire con certezza la copia dell'eseguibile modificato
    size_t total = 0;
    while (total < (size_t)end) // POSIX non garantisce che una singola write() scarichi l'intero buffer
    {
        ssize_t n = write(output, (unsigned char *)mapped + total, (size_t)end - total);
        if (n < 0)
        {
            if (errno == EINTR) // interrotto da un segnale prima di trasferire byte: riprovo senza fallire
                continue;
            close(output);
            munmap(mapped, (size_t)end);
            return 1;
        }
        if (n == 0) // guardia anti-loop infinito nel caso anomalo di write() che ritorna 0 senza errore
        {
            close(output);
            munmap(mapped, (size_t)end);
            return 1;
        }
        total += (size_t)n;
    }
    // su filesystem di rete come NFS, errori di flush ritardati (ENOSPC, EDQUOT, EIO) vengono riportati spesso solo da close().
    // su Linux non si ripete mai close() dopo un errore: il fd viene comunque rilasciato dal kernel.
    if (close(output) < 0)
    {
        munmap(mapped, (size_t)end);
        return 1;
    }
    munmap(mapped, (size_t)end);
    return 0;
}
