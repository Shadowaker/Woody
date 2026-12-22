bits 64 ; assemblero' con nasm -f bin(flat binary),e in questo caso nasm parte di default in modalita' 16 bit
; e' quindi necessario specificare bits 64 per indicare la modalita' di codifica x86-64(dimensione dei registri 64 bit,
; default operand size 32bit con REX.W per 64 bit, address size 64bit, indirizzamento RIP-relative, registri r8-r15)

; macro di appoggio per invocare la routine quarter_round sui 4 indici (0..15) della matrice di lavoro work[16] 
; allocata sullo stack a partire da [rsp + 64]
; viene espansa testualmente da NASM prima di generare il codice macchina (come #define in C), sostituendo %1, %2,
; %3, %4 con i 4 argomenti posizionali passati e valutando (%1 * 4) a compile-time,o meglio ad assemble-time, come costante 
; immediata dentro lo spiazzamento dell'istruzione lea
; nei primi 64 byte ([rsp + 0 .. rsp + 63]) tengo invece la copia intatta di state[16] necessaria sia per il feed-forward 
; finale sia per cifrare/decifrare i blocchi successivi

%macro DO_QR 4 ; il 4 segnala al preprocessore testuale integrato in nasm che la macro accetta 4 argomenti posizionali, che 
; saranno le 4 word argomento della funzione di quarter round caricate nei registri rdi rsi rdx rcx secondo specifiche ABI V
    lea rdi, [rsp + 64 + (%1 * 4)]
    lea rsi, [rsp + 64 + (%2 * 4)]
    lea rdx, [rsp + 64 + (%3 * 4)]
    lea rcx, [rsp + 64 + (%4 * 4)]
    call qr
%endmacro


_start:
    ; salvo TUTTI i registri(callee e caller saved),compresi rcx e r11 che verranno sporcati dalla syscall write,
    ; per lasciare lo stato della CPU identico a quello atteso dallo _start originale (es. rdx = rtld_fini)

    push rax  ; salvo rax per prima, cosi restera' in fondo allo stack nel frame salvato per lo scambio finale con xchg
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    pushfq    ; salvo sullo stack lo stato dei registri RFLAGS

    ; stampo "....WOODY....\n" su stdout (syscall write = 1)
    mov eax, 1  ; scrivere mov eax, 1 produce esattamente rax = 0x00...01, ma risparmia 1 byte di prefisso REX.W (0x48) 
    ; richiesto da mov rax, 1 ,riducendo la dimensione finale dello stub iniettato nel codecave
    mov edi, 1  ; carico stdout come primo argomento
    lea rsi, [rel msg] ; copio l'indirizzo della label contenente il messaggio da stampare, secondo argomento di write
    mov edx, 14        ; lunghezza in bytes della stringa da stampare
    syscall

    ; alloco sullo stack (128 byte),ovvero lo spazio per due matrici contigue da 64 bytes ciascuna(16 word uint32_t * 4 bytes)
    ;    [rsp + 0  .. rsp + 63]  -> state[16] (stato base ChaCha20: costanti, key, counter, nonce)
    ;    [rsp + 64 .. rsp + 127] -> work[16]  (matrice di lavoro per i 20 round e keystream)
    sub rsp, 128
    cld                     ; garantisce direzione in avanti (DF = 0) per rep movsd/stosd

    ; alloco in stack le word 0..3 : costanti ASCII "expand 32-byte k" in little-endian
    ; nonostante word sia nelle specifiche RFC di chacha20 un unsigned int 32 bit, in NASM un uint32_t corrisponde 
    ; ad una dword: c'e' dunque una collisione terminologica tra l'architettura x86,che ha congelato la parola word 
    ; a 16 bit nel 1978, e il suo uso comune in ambito crittografico e su altre architetture cpu come intero a 32 bit 

    mov dword [rsp + 0],  0x61707865    ; "expa"
    mov dword [rsp + 4],  0x3320646e    ; "nd 3"
    mov dword [rsp + 8],  0x79622d32    ; "2-by"
    mov dword [rsp + 12], 0x6b206574    ; "te k"

    ; word 4..11: copia dei 32 byte (8 dword) della chiave patchata dal packer in [rel key]
    lea rsi, [rel key]    ; copio in rsi l'indirizzo della key RIP-relative
    lea rdi, [rsp + 16]   ; copio in rdi l'indirizzo dello stack frame in cui copiare le 8 word della chiave
    mov ecx, 8            ; numero di iterazioni per rep, inoltre azzera anche i 32 bit alti di rcx, risparmiando 2 bytes di opcode
    rep movsd             ; move string doubleword, sposta dword dal source index rsi al destination index rdi e avanza entrambi 
    ; i registri di 4, inoltre decrementa ad ogni iterazione il counter register rcx di 1

    ; word 12..15: block counter = 0 e nonce[3] = {0, 0, 0} (identici al packer C)
    xor eax, eax            ; resetto rax e lo uso per copiare 0 nelle 4 word di interesse
    mov [rsp + 48], eax     ; counter = 0
    mov [rsp + 52], eax     ; nonce[0] = 0
    mov [rsp + 56], eax     ; nonce[1] = 0
    mov [rsp + 60], eax     ; nonce[2] = 0

    ; quando il kernel avvia il binario modificato woody, lo stub iniettato non sa a quale vaddr reale e' finito il codice 
    ; cifrato (con PIE + ASLR cambia ad ogni esecuzione), ma conosce con certezza l'offset del codice cifrato rispetto all'
    ; inizio dello stub perche' la distanza(crypt delta = crypt_vaddr - stub_vaddr) tra i due resta costante
    ; (base + stub_vaddr) + (crypt_vaddr - stub_vaddr) = base + crypt_vaddr
    ; base e' il vaddr assoluto di partenza in ram a cui il kernel carica l'eseguibile woody modificato al lancio, 0 in ET_EXEC
    ; load_bias != 0 in ET_DYN(casuale con ASLR attivo; fisso, tipicamente 0x555555554000, con ASLR spento ad es. in gdb)
    ; stub_vaddr e' l'offset relativo del punto di iniezione dello stub calcolato rispetto al base
    ; calcolo ASLR-safe dell'indirizzo base del buffer cifrato in RAM
    lea r14, [rel _start]               ; r14 = base(cioe' il vaddr assoluto assegnato da ASLR al nuovo eseguibile) + stub_vaddr 
    ; (cioe' l'offset di iniezione dello stub)
    ; questa somma corrisponde esattamente a quello che in realta' e' l'entry point del nuovo eseguibile woody modificato,cioe'la label _start
    mov rax, 0xBBBBBBBBBBBBBBBB         ; placeholder patchato con crypt_delta (int64_t),cioe' la differenza tra crypt_vaddr e stub_vaddr

    add r14, rax                        ; r14 = base + crypt_vaddr (puntatore al buffer cifrato)
    ; poiché crypt_delta è negativo (il codice cifrato sta prima dello stub), sommarlo fa arretrare r14 esattamente all'
    ; inizio del buffer cifrato in RAM 
    ; perché non fare direttamente add r14, 0xBBBB...? Perché in x86-64 l'istruzione add r64, imm64 non esiste: add accetta al 
    ; massimo un immediato a 32 bit esteso con segno (±2 GiB)
    ; l'unica famiglia di istruzioni che può caricare un immediato pieno a 64 bit è mov r64, imm64 (movabs). Usare rax come registro
    ; di appoggio garantisce sia il supporto a qualsiasi int64_t sia la presenza di un blocco contiguo di esattamente 8 byte BB nel flat binary.
    mov r15, 0xCCCCCCCCCCCCCCCC         ; placeholder patchato con crypt_len (uint64_t)

    test r15, r15                       ; se crypt_len == 0, salto direttamente alla pulizia
    jz .cleanup


    .block_loop:
    ; copia state[0..15] in work[0..15]
    mov rsi, rsp
    lea rdi, [rsp + 64]
    mov ecx, 16
    rep movsd

    ; 20 round = 10 iterazioni di doppio round (4 colonne + 4 diagonali)
    mov rbp, 10

.round_loop:
    ; round colonne
    DO_QR 0, 4, 8,  12
    DO_QR 1, 5, 9,  13
    DO_QR 2, 6, 10, 14
    DO_QR 3, 7, 11, 15
    
    ; round diagonali
    DO_QR 0, 5, 10, 15
    DO_QR 1, 6, 11, 12
    DO_QR 2, 7, 8,  13
    DO_QR 3, 4, 9,  14

    dec rbp
    jnz .round_loop

    xor ecx, ecx ; azzero rcx per farlo ripartire da 0 nel ciclo feed-forward successivo

.add_state:  ; feed forward work[i] += state[i] (mod 2^32) per i = 0..15
    mov eax, [rsp + rcx*4]
    ; l'architettura x86-64 codifica in hardware un byte SIB direttamente dentro l'istruzione di accesso alla memoria che calcola l'Indirizzo 
    ; effettivo = Base + (Index * Scale) + Displacement
    ; Base : registro base(rsp)   Index: registro indice (rcx)   Scale: fattore di scala hardware fisso (1, 2, 4 o 8, corrispondente a uint8_t,
    ; uint16_t, uint32_t, uint64_t)  Displacement: offset costante a 8 o 32 bit (64)
    ; permette di indicizzare un array di uint32_t sullo stack (work[rcx]) senza istruzioni extra di moltiplicazione o shift
    ; focus su SIB a fondo pagina
    add [rsp + 64 + rcx*4], eax  ; indirizzamento SIB (Scale-Index-Base): [rsp + 64 + rcx*4]
    inc ecx
    cmp ecx, 16
    jl .add_state

    ; chacha20 produce blocchi keystream di 64 byte alla volta, mentre r15 contiene il numero di byte che rimangono da decifrare
    ; non e' detto che questo numero sia un esatto multiplo di 64, devo dunque assicurarmi di stabilire quanti bytes devo decifrare ad ogni iterazione
    ; calcolo branchless dei byte da processare in questo blocco: rcx = min(64, r15)
    ; cmovb (Conditional Move if Below): copia r15 in rcx solo se il Carry Flag CF = 1 (ovvero r15 < 64 nel confronto unsigned imposto da cmp)
    ; calcola min(64, r15) senza istruzioni di salto (jb), evitando qualsiasi branch misprediction nella pipeline della CPU 
    ; per confronti signed si usa cmovl — Less — che controlla SF != OF; per unsigned si usa sempre cmovb — Below
    mov rcx, 64              ; assumo che il blocco sia di 64 byte
    cmp r15, 64              ; comparo il blocco da processare con 64 unsigned
    cmovb rcx, r15           ; se r15 < 64, allora il CF == 1 e sovrascrive rcx con r15
    ; in caso contrario, cioe' r15 >= 64,non fa niente e rcx resta 64
    xor edx, edx             ; resetto rdx che mi servira' come indice per lo xor loop

.xor_loop: ; XOR in-place tra il keystream serializzato in [rsp + 64] e la RAM cifrata in [r14]
    mov al, [rsp + 64 + rdx]            ; legge il byte di keystream all'indice rdx e lo sposta nella parte bassa di rax(al)
    xor [r14 + rdx], al                 ; xor in place tra keystream e buffer cifrato
    inc rdx                             ; incremento indice byte keystream
    cmp rdx, rcx                        ; confronto indice con rcx,che contiene min(64,r15),cioe' la dimensione del blocco corrente da decifrare
    jl .xor_loop                        ; itero fino a xorare l'intero blocco

    add r14, rcx                        ; r14 non si e' mai mosso,ma lo ho percorso con l'indice rdx
    ; terminato il blocco,devo avanzare il puntatore al buffer per passare al successivo blocco
    ; tanto sono certo che rcx varra' 64 per tutti i blocchi pieni,tranne eventualmente l'ultimo
    sub r15, rcx                        ; decremento il contatore globale dei bytes rimanenti da decifrare
    inc dword [rsp + 48]                ; incrementa il block counter a 32 bit
    test r15, r15                       ; itero finche' non ho esaurito il buffer
    jnz .block_loop

.cleanup:
    ; zeroizzazione (memory scrubbing) dello stack frame prima di rilasciarlo,
    ; per non lasciare chiave o keystream residui in RAM
    mov rdi, rsp              ; rdi = indirizzo di partenza di state[0]
    xor eax, eax              ; valore da sovrascrivere,cioe' zero
    mov ecx, 32               ; quante volte scrivere 0, 32 dword = 128 byte
    rep stosd     ; repeat stos(Store String),stos scrive un valore da rax(o meglio dal sottoregistro eax) a rdi e sposta il puntatore in avanti
    ; d per double word, cioe' lavora a blocchi di 32 bit alla volta, ripetuti finche' il contatore rcx non arriva a 0
    add rsp, 128


    ; salto all' OEP (ninja jump)
    ; carico il placeholder a 64 bit per l'oep,sara' poi il packer C a cercare e sostituire questi bytes
    lea rax, [rel _start]    ; indirizzo reale di _start (base + stub vaddr),cioe' l'indirizzo reale a runtime in cui il kernel ha mappato l'inizio
    ; dello stub: in sostanza l'entry point dell'eseguibile modificato
    mov r11, 0xAAAAAAAAAAAAAAAA ; placeholder int64_t(OEP originale - stub_vaddr),cioe' il delta tra oep originale e oep modificato
    add rax, r11                ; rax = (base + stub_vaddr) + (oep_originale - stub_vaddr),cioe rax = base + OEP_originale,cioe' basicamente il 
    ; vaddr a runtime della prima istruzione del programma originale
    ; OEP e' l'entry point originale che trovo in header->e_entry dell'elf originale
    ; stub_vaddr e' l'indirizzo virtuale a cui incollo lo stub: essendo il PT_LOAD RX dell'elf localizzato
    ; all'indirizzo p_vaddr e lungo p_filesz,lo stub verra' incollato subito dopo,cioe' stub_vaddr = p_vaddr + p_filesz
    ; dal momento che i compilatori moderni creano binari PIE di tipo ET_DYN,l'indirizzo base sara' il vaddr casuale a cui il
    ; kernel carichera' il binario ogni volta che lancio il programma,sommandolo a tutti gli indirizzi scritti nell'header elf
    ; motivo per cui lo stub (_start) andra' caricato all'indirizzo base + stub_vaddr e l'OEP del mio eseguibile originale si trova in 
    ; realta' all'indirizzo base + OEP
    ; base viene deciso a runtime dal kernel,ma la distanza in byte tra il mio stub e l'OEP e' fissa : delta = OEP - stub_vaddr
    ; quando lo stub gira in RAM: lea rax, [rel _start] legge l'Instruction Pointer (RIP) attuale e mette in rax l'indirizzo reale in cui si trova 
    ; lo stub in quel momento: base + stub_vaddr 
    ; add rax, r11 ci somma il delta (OEP - stub_vaddr) 
    ; base + stub_vaddr + (OEP - stub_vaddr) = base + OEP
    ; stub_vaddr si annulla da solo e in rax ottengo l'indirizzo esatto dell'OEP in RAM, sia che il binario sia ET_EXEC (base = 0) sia che sia 
    ; ET_DYN(PIE,base = random address scelto dal kernel).
    
    ; ripristino i registri allo stato originale nell'ordine opposto in cui sono stati pushati sullo stack in apertura
    popfq  ; eseguire popfq dopo il precedente add rax, r11 e' essenziale perche' add modifica gli RFLAGS,ma eseguendo popfq dopo i flag modificati
    ; vengono subito sovrascritti con i flags originali
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    ; per adesso non faccio pop rax,cosi' in cima allo stack rimane ancora il rax originale

    ; scambio il contenuto di rax(OEP) con quello che e' in cima allo stack,cosi che rax riprende il suo valore originale
    ; e sullo stack ci finisce l'indirizzo OEP
    xchg rax, [rsp]


    ; ret esegue un pop rip(legge [rsp] in rip e fa rsp += 8),di norma rimuove l'indirizzo di memoria di ritorno che una call ha lasciato
    ; in cima allo stack,e lo sposta in rip
    ; con xchg noi abbiamo spostato in [rsp] l'OEP,che finira' in rip con ret : il programma vero puo' dunque partire
    ; al salto lo stack e' pulito , rsp e' tornato esattamente al valore d'ingresso (punta ad argc), e i registri/flag intatti
    
    ret


; subroutine quarter round RFC 8439:
; input: rdi = &a, rsi = &b, rdx = &c, rcx = &d (puntatori a uint32_t in work[])
qr:
    mov eax, [rdi]                      ; a
    mov ebx, [rsi]                      ; b
    mov r8d, [rdx]                      ; c
    mov r9d, [rcx]                      ; d

    add eax, ebx                        ; a += b
    xor r9d, eax                        ; d ^= a
    rol r9d, 16                         ; d <<<= 16   rol (Rotate Left): a differenza dello shift logico shl (che butta via i bit alti e 
    ; riempie di zeri a destra), rol fa rientrare nei bit meno significativi (LSB) i bit che escono dai più significativi (MSB)
    ; e' l'operazione fondamentale dei cifrari ARX perché è una permutazione invertibile che propaga ogni bit verso l'alto senza perdere bit
    ; (permutazione biunivoca) eseguita tipicamente in 1 solo ciclo di clock dall'ALU

    add r8d, r9d                        ; c += d
    xor ebx, r8d                        ; b ^= c
    rol ebx, 12                         ; b <<<= 12

    add eax, ebx                        ; a += b
    xor r9d, eax                        ; d ^= a
    rol r9d, 8                          ; d <<<= 8

    add r8d, r9d                        ; c += d
    xor ebx, r8d                        ; b ^= c
    rol ebx, 7                          ; b <<<= 7

    mov [rdi], eax
    mov [rsi], ebx
    mov [rdx], r8d
    mov [rcx], r9d
    ret


msg: db "....WOODY....", 10
; perche' sto definendo la label msg alla fine del sorgente e non all'inizio come tradizionalmente si fa in assembly? perche' questo stub non 
; verra' compilato con nasm -f elf64,ottenendo cosi un eseguibile in cui le sezioni dati e codice eseguibile sono fisicamente separate nell'elf 
; finale,ma con nasm -f bin,ottenendo un flat binary senza sezioni e metadati,un unico flusso di bytes scritti dall'alto in basso nello stesso 
; ordine in cui nasm incontra il sorgente
; quando nel packer impostero' come nuovo OEP il vaddr dello stub,la cpu iniziera' a eseguire direttamente lo stub iniettato dal primo bytes
; se trovasse li' la label msg,non sapendo che deve interpretarla come caratteri ASCII di una stringa,proverebbe a passarli al frontend
; del decoder della cpu come opcodes,cioe' istruzioni,mandando tutto in SIGSEGV. Mettendo la label dopo ret invece,l'esecuzione partira' 
; dal byte 0 dello stub e proseguira' fino a ret, per poi saltare all'OEP originale. L'instruction pointer non puntera' mai ai bytes della label,
; che verranno letti unicamente come dati tramite lo mnemonico lea

key: times 32 db 0xDD                   ; slot da 32 byte patchato a packing-time con la key


