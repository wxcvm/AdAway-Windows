#include <assert.h>
#include <wchar.h>
#include "../listener_restore_parent.h"
int main(void) {
    wchar_t nested[]=L"D:\\Apps\\Program Files", drive[]=L"C:\\",
        shallow[]=L"C:\\Program Files", unc[]=L"\\\\server\\part",
        relative[]=L"foo", trailing[]=L"C:\\Apps\\", empty[]=L"",
        relativeDrive[]=L"D:abc", slashes[]=L"D:\\a/b", colon[]=L":";
    assert(lr_parent_step(nested)==1 && !wcscmp(nested,L"D:\\Apps"));
    assert(lr_parent_step(nested)==1 && !wcscmp(nested,L"D:\\"));
    assert(lr_parent_step(nested)==0);
    assert(lr_parent_step(drive)==0);
    assert(lr_parent_step(shallow)==1 && !wcscmp(shallow,drive));
    assert(lr_parent_step(unc)==-1 && lr_parent_step(relative)==-1);
    assert(lr_parent_step(trailing)==-1 && lr_parent_step(empty)==-1);
    assert(lr_parent_step(relativeDrive)==-1 && lr_parent_step(slashes)==-1);
    assert(lr_parent_step(colon)==-1 && lr_parent_step(NULL)==-1);
    return 0;
}
