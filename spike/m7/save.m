// SPDX-License-Identifier: AGPL-3.0-or-later
#import <AppKit/AppKit.h>

// A real Launch Services client without windows or UI automation.
int main(void) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyProhibited];
        NSString *dir = [[NSBundle mainBundle].bundlePath stringByDeletingLastPathComponent];
        NSString *path = [dir stringByAppendingPathComponent:@"gui/b"];
        NSData *data = [@"new\n" dataUsingEncoding:NSUTF8StringEncoding];
        return [data writeToFile:path options:NSDataWritingAtomic error:nil] ? 0 : 1;
    }
}
